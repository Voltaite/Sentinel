<script lang="ts">
	import { onMount, untrack } from 'svelte';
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
		eventTypeLabel,
		EVENT_TYPE_LABELS,
		protocolLabel,
		resolveTriageStatus,
		severityBadge,
		signatureLabel,
		triageNoticeLabel,
		triageStatusMeta
	} from '$lib/alerts/format';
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
	import { sessionStore } from '$lib/auth/session';
	import AlertDrawer from '$lib/components/alerts/AlertDrawer.svelte';
	import AlertTimeseries from '$lib/components/alerts/AlertTimeseries.svelte';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const PAGE_SIZE = 50;
	const MAX_PENDING_ALERTS = 500;
	const ALERT_COUNT_HINT =
		'同一传感器、同一签名、同一源 IP 与目的 IP 的告警条数（不含端口与协议，不受其他筛选影响；未选时间窗时为全部保留数据）';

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
	let filterError = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;
	let focusAlertId: string | null = null;
	let lastFocusKey: string | null = null;
	let focusToken = 0;

	let selectedKey = $state<string | null>(null);
	let selectedAlert = $state<AlertItem | null>(null);
	let drawerOpen = $state(false);
	let searchInput: HTMLInputElement | undefined = $state();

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
	let selectedIndex = $derived(
		selectedKey ? alerts.findIndex((alert) => alertKey(alert) === selectedKey) : -1
	);
	let allPageSelected = $derived(
		alerts.length > 0 && alerts.every((alert) => selectedBatchIds.includes(alert.alert_id))
	);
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
		connecting: 'bg-amber-400',
		open: 'bg-emerald-500',
		reconnecting: 'bg-amber-400',
		closed: 'bg-slate-400'
	};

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
		applyNow();
	}

	function setTimePreset(hours: number): void {
		draft.from = presetFrom(hours);
		draft.to = '';
		applyNow();
	}

	function clearTimeRange(): void {
		draft.from = '';
		draft.to = '';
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
		drawerOpen = false;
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

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div>
			<h1 class="text-xl font-semibold text-slate-900">告警 Triage</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				首屏待处理队列 · 筛选条件同步 URL · 快捷键 <kbd class="font-mono">/</kbd>
				<kbd class="font-mono">j/k</kbd> <kbd class="font-mono">Enter</kbd>
				<kbd class="font-mono">a</kbd> <kbd class="font-mono">c</kbd>
				<kbd class="font-mono">Esc</kbd>
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span
				class="inline-flex items-center gap-1.5 rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200"
				title="GET /api/v1/stream/alerts"
			>
				<span class="h-1.5 w-1.5 rounded-full {streamStatusDot[streamStatus]}"></span>
				{streamStatusLabel[streamStatus]}
			</span>
			<span class="text-xs text-slate-500">已加载 {formatNumber(alerts.length)} 条</span>
			<details class="relative">
				<summary
					class="cursor-pointer list-none rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50"
				>
					列显示
				</summary>
				<div
					class="absolute right-0 z-20 mt-1 w-44 space-y-1 rounded-md border border-slate-200 bg-white p-2 shadow-lg"
				>
					<p class="px-1 pb-1 text-[11px] font-medium text-slate-500">显示列（本地记忆）</p>
					{#each ALERT_COLUMN_DEFS as column (column.id)}
						<label class="flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 text-xs text-slate-600 hover:bg-slate-50">
							<input
								type="checkbox"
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
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={manualRefresh}
				disabled={loading || filterError !== null}
			>
				刷新
			</button>
		</div>
	</header>

	{#if bannerText}
		<div aria-live="polite">
			<button
				type="button"
				class="flex w-full items-center justify-between gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-left text-xs font-medium text-sky-800 transition-colors hover:bg-sky-100"
				onclick={manualRefresh}
			>
				<span>{bannerText}</span>
				<span class="shrink-0 rounded bg-sky-600 px-2 py-0.5 text-[11px] text-white">刷新</span>
			</button>
		</div>
	{/if}

	{#if !canWrite}
		<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
			{readOnlyMessage}
		</p>
	{/if}

	{#if (triageError || triageNotice) && !drawerOpen}
		<div
			class="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs {triageError
				? 'border-red-200 bg-red-50 text-red-700'
				: 'border-emerald-200 bg-emerald-50 text-emerald-700'}"
			role={triageError ? 'alert' : 'status'}
		>
			<span class="break-words">{triageError ?? triageNotice}</span>
			<button
				type="button"
				class="rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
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
	<section class="space-y-2 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
			<label class="block min-w-0 text-xs sm:col-span-2">
				<span class="text-slate-500">搜索（q，后端暂未实现全文检索）</span>
				<input
					bind:this={searchInput}
					type="search"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="按 / 聚焦；q 会写入 URL，但后端当前忽略"
					value={draft.q}
					oninput={(event) => onTextFilterInput('q', event)}
					onkeydown={handleFilterKeydown}
				/>
				<span class="mt-0.5 block text-[10px] text-amber-600">q 已透传但后端忽略，不计入筛选计数</span>
			</label>

			<div class="block min-w-0 text-xs">
				<span class="text-slate-500">严重级别</span>
				<div class="mt-1 flex flex-wrap gap-1">
					{#each [1, 2, 3, 4] as code (code)}
						{@const badge = severityBadge(code)}
						<button
							type="button"
							class="rounded-full px-2 py-1 text-[11px] font-medium transition-colors {draft.severity.includes(
								code
							)
								? badge.className
								: 'bg-slate-50 text-slate-500 ring-1 ring-slate-200 hover:bg-slate-100'}"
							aria-pressed={draft.severity.includes(code)}
							onclick={() => toggleSeverity(code)}
						>
							{badge.label}
						</button>
					{/each}
				</div>
			</div>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">事件类型</span>
				<input
					type="text"
					list="alert-event-types"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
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

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">传感器</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="sensor_id"
					value={draft.sensor_id}
					oninput={(event) => onTextFilterInput('sensor_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">资产（源或目标）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="asset（可逗号分隔）"
					value={draft.asset}
					oninput={(event) => onTextFilterInput('asset', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">精确资产名（asset_name，不拆逗号）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="完全匹配 src_asset/dst_asset（可含逗号）"
					value={draft.asset_name}
					oninput={(event) => onTextFilterInput('asset_name', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">签名 ID</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="signature_id（可逗号分隔）"
					value={draft.signature_id}
					oninput={(event) => onTextFilterInput('signature_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">源 IP（src_ip）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 10.0.0.5 或 2001:db8::1"
					value={draft.src_ip}
					oninput={(event) => onTextFilterInput('src_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">目标 IP（dst_ip）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 10.0.0.10 或 2001:db8::10"
					value={draft.dst_ip}
					oninput={(event) => onTextFilterInput('dst_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">目标端口（dst_port）</span>
				<input
					type="text"
					inputmode="numeric"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="0-65535"
					value={draft.dst_port}
					oninput={(event) => onTextFilterInput('dst_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">资产组（asset_group）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="目标资产所属分组"
					value={draft.asset_group}
					oninput={(event) => onTextFilterInput('asset_group', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">处置状态（status）</span>
				<select
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					value={draft.status}
					onchange={(event) => {
						draft.status = (event.currentTarget as HTMLSelectElement).value;
						applyNow();
					}}
				>
					<option value="">全部</option>
					<option value="open">待处理（open，含未处置）</option>
					<option value="untriaged">未处置（untriaged）</option>
					<option value="acknowledged">已确认（acknowledged）</option>
					<option value="closed">已关闭（closed）</option>
					<option value="false_positive">误报（false_positive）</option>
				</select>
			</label>
		</div>

		<div class="grid grid-cols-1 gap-2 border-t border-slate-100 pt-2 sm:grid-cols-2 lg:grid-cols-4">
			<div class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">时间范围（输入均为北京时间 UTC+8）</span>
				<div class="flex flex-wrap gap-1">
					{#each timePresets as preset (preset.hours)}
						<button
							type="button"
							class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-600 hover:bg-slate-50"
							onclick={() => setTimePreset(preset.hours)}
						>
							{preset.label}
						</button>
					{/each}
					<button
						type="button"
						class="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-500 hover:bg-slate-100"
						onclick={clearTimeRange}
					>
						清除时间
					</button>
				</div>
			</div>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">开始时间（from，北京时间（UTC+8））</span>
				<input
					type="datetime-local"
					step="1"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					value={rfc3339ToLocalInput(draft.from)}
					onchange={(event) => onDateFilterChange('from', event)}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">结束时间（to，留空 = 当前）</span>
				<input
					type="datetime-local"
					step="1"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					value={rfc3339ToLocalInput(draft.to)}
					onchange={(event) => onDateFilterChange('to', event)}
				/>
			</label>

			<div class="flex flex-wrap items-center justify-end gap-2">
				<span class="text-[11px] text-slate-400">已启用 {activeCount} 项筛选</span>
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-50"
					disabled={!hasActiveFilters(draft) && activeCount === 0}
					onclick={resetFilters}
				>
					重置筛选
				</button>
			</div>
		</div>

		{#if filterError}
			<p class="rounded-md border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
				{filterError}
			</p>
		{/if}
	</section>

	<AlertTimeseries {filters} />

	<!-- List -->
	{#if loading}
		<div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
			<div class="space-y-2" aria-hidden="true">
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
			</div>
			<p class="mt-3 text-xs text-slate-500">正在加载告警…</p>
		</div>
	{:else if filterError && alerts.length === 0}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">筛选条件无效</p>
			<p class="mt-1 break-words text-xs text-red-700">{filterError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={resetFilters}
			>
				清除筛选并重试
			</button>
		</div>
	{:else if firstLoadError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">告警加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{firstLoadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={manualRefresh}
			>
				重试
			</button>
		</div>
	{:else if alerts.length === 0 && !nextCursor}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center shadow-sm">
			{#if hasActiveFilters(filters)}
				<p class="text-sm font-medium text-slate-700">没有符合筛选条件的告警</p>
				<p class="mt-1 text-xs text-slate-500">调整筛选条件或重置后重试。</p>
				<button
					type="button"
					class="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
					onclick={resetFilters}
				>
					清除筛选
				</button>
			{:else}
				<p class="text-sm font-medium text-slate-700">暂无告警</p>
				<p class="mt-1 text-xs text-slate-500">当前时间窗口内没有匹配的告警记录。</p>
			{/if}
		</div>
	{:else if alerts.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-6 text-center shadow-sm">
			<p class="text-sm font-medium text-slate-700">当前页没有匹配的告警</p>
			<p class="mt-1 text-xs text-slate-500">状态筛选需要分批扫描，可继续加载后续记录。</p>
			{#if loadMoreError}
				<div
					class="mx-auto mt-3 flex max-w-xl flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-left text-xs text-red-800"
					role="alert"
				>
					<p class="break-words">加载更多失败：{loadMoreError}</p>
					<button
						type="button"
						class="rounded-md border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100 disabled:opacity-60"
						onclick={() => void loadMore()}
						disabled={loadingMore}
					>
						{loadingMore ? '重试中…' : '重试加载更多'}
					</button>
				</div>
			{:else}
				<button
					type="button"
					class="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '扫描中…' : '继续加载'}
				</button>
			{/if}
		</div>
	{:else}
		<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 shadow-sm">
			<div class="flex flex-wrap items-center gap-2 text-xs">
				<label class="inline-flex cursor-pointer items-center gap-1.5 text-slate-600">
					<input
						type="checkbox"
						class="h-3.5 w-3.5"
						checked={allPageSelected}
						onchange={toggleAllPage}
					/>
					<span>全选当前页</span>
				</label>
				<span class="text-slate-500">已选 {formatNumber(selectedBatchIds.length)} 条</span>
				{#if selectedBatchIds.length > 0}
					<button
						type="button"
						class="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[11px] text-slate-600 hover:bg-slate-50"
						onclick={clearBatchSelection}
					>
						清空选择
					</button>
				{/if}
			</div>
			{#if canWrite}
				<div class="flex flex-wrap items-center gap-1.5">
					<select
						class="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700"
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
						class="w-36 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700 disabled:bg-slate-50 disabled:text-slate-400"
						placeholder={batchStatus === 'open' ? '重新打开不指定负责人' : '负责人用户 ID（可选）'}
						aria-label="批量处置负责人"
						bind:value={batchAssignee}
						disabled={batchStatus === 'open'}
					/>
					<input
						type="text"
						class="w-48 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700"
						placeholder="备注（可选，留空将清空原备注）"
						aria-label="批量处置备注"
						bind:value={batchNote}
					/>
					<button
						type="button"
						class="rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
						disabled={batchBusy || selectedBatchIds.length === 0}
						onclick={() => void submitBatchTriage()}
					>
						{batchBusy ? '批量处置中…' : `批量处置（${selectedBatchIds.length}）`}
					</button>
				</div>
			{:else}
				<span class="text-[11px] text-slate-400">只读账号不可批量处置</span>
			{/if}
		</div>

		{#if batchError || batchNotice}
			<div
				class="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs {batchError
					? 'border-red-200 bg-red-50 text-red-700'
					: 'border-emerald-200 bg-emerald-50 text-emerald-700'}"
				role={batchError ? 'alert' : 'status'}
			>
				<span class="break-words">{batchError ?? batchNotice}</span>
				<button
					type="button"
					class="rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
					onclick={() => {
						batchError = null;
						batchNotice = null;
					}}
				>
					关闭
				</button>
			</div>
		{/if}

		<div class="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
			<div
				data-testid="alerts-list-columns"
				class="hidden items-center border-b border-slate-200 bg-slate-50 py-1.5 pl-9 pr-3 text-[11px] font-medium uppercase tracking-wide text-slate-500 md:grid md:gap-3"
				style="grid-template-columns: {gridTemplate}"
			>
				{#if columnPrefs.time}<span data-column="time">时间</span>{/if}
				{#if columnPrefs.severity}<span data-column="severity">级别</span>{/if}
				{#if columnPrefs.signature}<span data-column="signature">签名</span>{/if}
				{#if columnPrefs.count}
					<span
						data-column="count"
						title={ALERT_COUNT_HINT}
						aria-label={`告警次数：${ALERT_COUNT_HINT}`}>告警次数</span
					>
				{/if}
				{#if columnPrefs.endpoints}<span data-column="endpoints">源 → 目的</span>{/if}
				{#if columnPrefs.protocol}
					<span data-column="protocol" class="hidden xl:block">协议</span>
				{/if}
				{#if columnPrefs.status}<span data-column="status">确认状态</span>{/if}
				{#if columnPrefs.assignee}<span data-column="assignee">负责人 / 更新时间</span>{/if}
			</div>

			<ul class="divide-y divide-slate-100">
				{#each alerts as alert (alertKey(alert))}
					{@const key = alertKey(alert)}
					{@const selected = selectedKey === key}
					{@const stateInfo = triageStates[alert.alert_id]}
					{@const statusMeta = triageStatusMeta(
						resolveTriageStatus(stateInfo?.status, alert.triage_status)
					)}
					{@const countLabel = alertCountLabel(alert.alert_count)}
					{@const triageUpdated = alert.triage_updated_at ?? stateInfo?.updated_at ?? null}
					{@const assignee = alert.assignee_id ?? stateInfo?.assignee_id ?? null}
					{@const batchSelected = selectedBatchIds.includes(alert.alert_id)}
					<li
						class="flex min-w-0 items-start gap-2 px-3 py-2 transition-colors {selected
							? 'bg-sky-50/80 ring-1 ring-inset ring-sky-100'
							: 'hover:bg-slate-50'}"
					>
						<input
							type="checkbox"
							class="mt-1 h-3.5 w-3.5 shrink-0"
							aria-label={`选择告警 ${alert.signature}`}
							checked={batchSelected}
							onchange={(event) =>
								setBatchSelection(
									alert.alert_id,
									(event.currentTarget as HTMLInputElement).checked
								)}
						/>
						<button
							type="button"
							class="flex min-w-0 flex-1 flex-wrap items-center gap-1 text-left text-sm md:grid md:items-center md:gap-3"
							style="grid-template-columns: {gridTemplate}"
							aria-current={selected ? 'true' : undefined}
							onclick={() => openAlert(alert)}
						>
							{#if columnPrefs.time}
								<span
									data-column="time"
									class="hidden font-mono text-xs text-slate-500 md:block"
								>
									{formatTimestamp(alert.ts)}
								</span>
							{/if}

							{#if columnPrefs.severity}
								<span
									data-column="severity"
									class="flex w-fit shrink-0 flex-wrap items-center gap-1"
								>
									<span
										class="rounded-full px-2 py-0.5 text-[11px] font-medium {severityBadge(
											alert.severity
										).className}"
									>
										{severityBadge(alert.severity).label}
									</span>
								</span>
							{/if}

							{#if columnPrefs.signature}
								<div data-column="signature" class="min-w-0">
									<p class="break-words text-slate-900">
										{signatureLabel(alert.signature, alert.signature_zh)}
									</p>
									<p
										data-testid="alert-mobile-summary"
										class="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500 md:hidden"
									>
										{#if columnPrefs.time}
											<span class="font-mono">{formatTimestamp(alert.ts)}</span>
										{/if}
										{#if columnPrefs.endpoints}
											<span class="break-all font-mono">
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
											class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {statusMeta.className}"
										>
											{statusMeta.label}
										</span>
										{#if columnPrefs.assignee}
											<span>
												{assignee ?? '—'}
												{#if triageUpdated}· {formatTimestamp(triageUpdated)}{/if}
											</span>
										{/if}
									</p>
								</div>
							{/if}

							{#if columnPrefs.count}
								<span
									data-column="count"
									title={ALERT_COUNT_HINT}
									class="hidden truncate font-mono text-xs text-slate-600 md:block"
								>
									{countLabel}
								</span>
							{/if}

							{#if columnPrefs.endpoints}
								<div data-column="endpoints" class="hidden min-w-0 md:block">
									<p class="truncate font-mono text-xs text-slate-600">
										{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
									</p>
									<p class="truncate text-[11px] text-slate-400">
										{#if alert.event_type && alert.sensor_id}
											{eventTypeLabel(alert.event_type)} · sensor {alert.sensor_id}
										{:else if alert.event_type}
											{eventTypeLabel(alert.event_type)}
										{:else if alert.sensor_id}
											sensor {alert.sensor_id}
										{/if}
									</p>
								</div>
							{/if}

							{#if columnPrefs.protocol}
								<span
									data-column="protocol"
									class="hidden truncate text-xs text-slate-500 xl:block"
								>
									{protocolLabel(alert)}
								</span>
							{/if}

							{#if columnPrefs.status}
								<span data-column="status" class="hidden w-fit md:flex">
									<span
										class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {statusMeta.className}"
									>
										{statusMeta.label}
									</span>
								</span>
							{/if}

							{#if columnPrefs.assignee}
								<span
									data-column="assignee"
									class="hidden min-w-0 truncate text-[11px] text-slate-500 md:block"
								>
									{assignee ?? '—'}
									{#if triageUpdated}
										· {formatTimestamp(triageUpdated)}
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
				class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
				role="alert"
			>
				<p class="break-words">加载更多失败：{loadMoreError}</p>
				<button
					type="button"
					class="rounded-md border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100 disabled:opacity-60"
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
					class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '加载中…' : '加载更多'}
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
