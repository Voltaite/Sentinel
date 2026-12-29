<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		ApiError,
		describeApiError,
		getAlert,
		getAlertState,
		getMe,
		listAlertGroupEvents,
		listAlertGroups,
		listAlerts,
		setAlertGroupsState,
		setAlertState,
		type AlertFocusQuery,
		type AlertGroupEventItem,
		type AlertGroupItem,
		type AlertItem,
		type AlertState,
		type AlertStateStatus
	} from '$lib/api/client';
	import {
		batchNeedsEmptyNoteConfirm,
		buildAlertStateRequest,
		triageErrorMessage,
		validateNote
	} from '$lib/alerts/actions';
	import { applyStateToAlert, mergeTriageStates } from '$lib/alerts/state';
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
		GROUP_ALERT_PAGE_SIZE,
		GROUP_EVENT_PAGE_SIZE,
		GROUP_PAGE_SIZE,
		MAX_GROUP_BATCH,
		allPageGroupsSelected,
		buildEventAlertsQuery,
		buildGroupEventsQuery,
		buildGroupStateRequest,
		clearGroupTriageErrors,
		expandedCacheNeedsLoad,
		groupBatchValidationError,
		groupEventKey,
		groupKey,
		groupRuleDisplay,
		groupStateErrorMessage,
		mutationGuardCurrent,
		planExpandedCacheRefresh,
		reconcileSelectedGroupKeys,
		refreshEpochCurrent,
		removeSelectedGroupKeys,
		resolveSelectedGroupSelectors,
		somePageGroupsSelected,
		summarizeGroupTriage,
		togglePageGroupSelection,
		type GroupTriageSummary
	} from '$lib/alerts/group';
	import {
		EVENT_TYPE_LABELS,
		HOST_COMPROMISED_HINT,
		alertKey,
		eventTypeLabel,
		formatAlertEndpoints,
		formatEventTime,
		formatGroupEndpoints,
		formatProtocolValue,
		hostCompromisedBadge,
		protocolLabel,
		resolveTriageStatus,
		severityBadge,
		signatureLabel,
		signatureTitle,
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
	import { buildTriageReadout, derivePresetHours } from '$lib/alerts/triage';
	import { sessionStore } from '$lib/auth/session';
	import AlertDrawer from '$lib/components/alerts/AlertDrawer.svelte';
	import AlertTimeseries from '$lib/components/alerts/AlertTimeseries.svelte';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const MAX_PENDING_ALERTS = 500;
	const GROUP_COUNT_HINT =
		'事件次数为组内去重后的 60 秒时间桶数量；告警条数为原始告警行数（包含同组规则的命中）';
	const GROUP_SEVERITY_HINT = '按组内最高严重级别显示（数值越小级别越高，1 = 严重）';
	const GROUP_STATUS_HINT =
		'组内全部告警状态一致时显示该状态；存在多种状态时显示「混合状态」与各状态条数';
	const EMPTY_NOTE_CONFIRM = '备注留空会清空所选告警的原备注，是否继续？';

	const timePresets = [
		{ label: '最近 1 小时', hours: 1 },
		{ label: '最近 24 小时', hours: 24 },
		{ label: '最近 7 天', hours: 24 * 7 },
		{ label: '最近 30 天', hours: 24 * 30 }
	];

	const GROUP_STATUS_ACTIONS: { status: AlertStateStatus; label: string }[] = [
		{ status: 'acknowledged', label: '已确认' },
		{ status: 'closed', label: '已关闭' },
		{ status: 'false_positive', label: '标记为误报' },
		{ status: 'open', label: '重新打开' }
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
		| 'proto'
		| 'asset_group';

	interface GroupEventsState {
		items: AlertGroupEventItem[];
		total: number;
		nextCursor: string | null;
		loading: boolean;
		loadingMore: boolean;
		loaded: boolean;
		error: string | null;
	}

	interface EventAlertsState {
		items: AlertItem[];
		nextCursor: string | null;
		loading: boolean;
		loadingMore: boolean;
		loaded: boolean;
		error: string | null;
	}

	let groups = $state<AlertGroupItem[]>([]);
	let totalGroups = $state(0);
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

	let selectedGroupKey = $state<string | null>(null);
	let selectedKey = $state<string | null>(null);
	let selectedAlert = $state<AlertItem | null>(null);
	let drawerOpen = $state(false);
	// Element/alert that opened the drawer from the list; kept across remounts
	// when a related row switches the selected alert so closing returns focus
	// to the list row rather than <body>.
	let drawerOpener: HTMLElement | null = null;
	let drawerOriginAlertId: string | null = null;
	let drawerOriginGroupKey: string | null = null;
	let searchInput: HTMLInputElement | undefined = $state();
	let selectAllInput: HTMLInputElement | undefined = $state();

	let triageStates = $state<Record<string, AlertState>>({});
	let stateLoadingId = $state<string | null>(null);
	let stateErrorByAlert = $state<Record<string, string>>({});
	let stateRequestTokens: Record<string, number> = {};
	let triageBusy = $state(false);
	let triageError = $state<string | null>(null);
	let triageNotice = $state<string | null>(null);

	// Group batch selection and column preferences.
	let selectedGroupKeys = $state<string[]>([]);
	let batchStatus = $state<AlertStateStatus>('acknowledged');
	let batchNote = $state('');
	let batchAssignee = $state('');
	let batchBusy = $state(false);
	let batchError = $state<string | null>(null);
	let batchNotice = $state<string | null>(null);
	let columnPrefs = $state<AlertColumnPrefs>({ ...DEFAULT_ALERT_COLUMNS });

	// Lazily loaded group events and event -> raw alerts caches.
	let expandedGroups = $state<Record<string, boolean>>({});
	let groupEvents = $state<Record<string, GroupEventsState>>({});
	let expandedEvents = $state<Record<string, boolean>>({});
	let eventAlerts = $state<Record<string, EventAlertsState>>({});
	let groupNotes = $state<Record<string, string>>({});
	let groupTriageBusyKeys = $state<Record<string, boolean>>({});
	let groupTriageErrors = $state<Record<string, string>>({});
	let groupTriageTokens: Record<string, number> = {};
	let groupTriageGeneration = 0;
	let groupEventsTokens: Record<string, number> = {};
	let eventAlertsTokens: Record<string, number> = {};
	let expandedEpoch = 0;

	let pendingAlerts = $state<AlertItem[]>([]);
	let lagSkipped = $state(0);
	let reconnectGap = $state(false);
	let streamStatus = $state<AlertStreamStatus>('connecting');

	let canWrite = $derived(canWriteAlerts($sessionStore.user));
	let readOnlyMessage = $derived(readOnlyReason($sessionStore.user));
	let newCount = $derived(countMatchingAlerts(pendingAlerts, filters));
	let activeCount = $derived(activeFilterCount(filters));
	let groupTriageSummaries = $derived.by(() => {
		const map: Record<string, GroupTriageSummary> = {};
		for (const group of groups) {
			map[groupKey(group)] = summarizeGroupTriage(group.triage_status, group.triage_counts);
		}
		return map;
	});
	let triageReadout = $derived(
		buildTriageReadout(
			groups.map((group) => ({
				severity: group.severity,
				status: group.triage_status,
				triage_counts: group.triage_counts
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
		selectedGroupKey
			? groups.findIndex((group) => groupKey(group) === selectedGroupKey)
			: -1
	);
	let allPageSelected = $derived(allPageGroupsSelected(groups, selectedGroupKeys));
	let somePageSelected = $derived(
		!allPageSelected && somePageGroupsSelected(groups, selectedGroupKeys)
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

	function groupStatusDot(summary: GroupTriageSummary): string {
		return summary.mixed ? 'bg-warn' : statusDot[summary.status];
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
		drawerOriginGroupKey = null;
		selectedKey = null;
		selectedAlert = null;
	}

	function groupKeyForAlert(alert: AlertItem): string {
		return groupKey({
			sensor_id: alert.sensor_id,
			src_ip: alert.src_ip,
			dst_ip: alert.dest_ip,
			dst_port: alert.dest_port,
			proto: alert.proto
		});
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
			selectedGroupKeys = [];
			selectedGroupKey = null;
			resetExpandedCaches();
			batchError = null;
			batchNotice = null;
			resetDrawerSelection();
			filterError = decision.validationError;
			firstLoadError = null;
			loadMoreError = null;
			loading = false;
			loadingMore = false;
			groups = [];
			totalGroups = 0;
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
			selectedGroupKeys = [];
			selectedGroupKey = null;
			resetExpandedCaches();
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
		selectedGroupKeys = [];
		selectedGroupKey = null;
		resetExpandedCaches();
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

	function clearCidrFilter(): void {
		draft.cidr = '';
		applyNow();
	}

	// --- list loading -------------------------------------------------------

	function clearPendingAlerts(): void {
		pendingAlerts = [];
		lagSkipped = 0;
		reconnectGap = false;
	}

	function eventKeyGroup(key: string): string | null {
		try {
			const parsed: unknown = JSON.parse(key);
			if (Array.isArray(parsed) && typeof parsed[0] === 'string') return parsed[0];
		} catch {
			// Not an event cache key.
		}
		return null;
	}

	function resetExpandedCaches(): void {
		expandedEpoch += 1;
		// Filter/URL changes also invalidate in-flight group/batch mutations so
		// their late responses cannot write notices or reload the new filter.
		groupTriageGeneration += 1;
		expandedGroups = {};
		groupEvents = {};
		expandedEvents = {};
		eventAlerts = {};
		groupEventsTokens = {};
		eventAlertsTokens = {};
		groupNotes = {};
		groupTriageErrors = clearGroupTriageErrors(groupTriageErrors);
	}

	function pruneExpandedCaches(visibleGroups: readonly AlertGroupItem[]): void {
		const visible = new Set(visibleGroups.map(groupKey));
		const nextExpandedGroups: Record<string, boolean> = {};
		for (const [key, value] of Object.entries(expandedGroups)) {
			if (visible.has(key)) nextExpandedGroups[key] = value;
		}
		expandedGroups = nextExpandedGroups;

		const nextGroupEvents: Record<string, GroupEventsState> = {};
		for (const [key, value] of Object.entries(groupEvents)) {
			if (visible.has(key)) nextGroupEvents[key] = value;
		}
		groupEvents = nextGroupEvents;

		const nextExpandedEvents: Record<string, boolean> = {};
		for (const [key, value] of Object.entries(expandedEvents)) {
			const owner = eventKeyGroup(key);
			if (owner !== null && visible.has(owner)) nextExpandedEvents[key] = value;
		}
		expandedEvents = nextExpandedEvents;

		const nextEventAlerts: Record<string, EventAlertsState> = {};
		for (const [key, value] of Object.entries(eventAlerts)) {
			const owner = eventKeyGroup(key);
			if (owner !== null && visible.has(owner)) nextEventAlerts[key] = value;
		}
		eventAlerts = nextEventAlerts;

		const nextErrors: Record<string, string> = {};
		for (const [key, value] of Object.entries(groupTriageErrors)) {
			if (visible.has(key)) nextErrors[key] = value;
		}
		groupTriageErrors = nextErrors;
	}

	function applyExpandedCacheRefreshPlan(): string[] {
		const plan = planExpandedCacheRefresh({
			expandedGroups,
			groupEvents,
			expandedEvents,
			eventAlerts,
			visibleGroupKeys: groups.map(groupKey)
		});
		expandedEpoch += 1;
		expandedGroups = plan.expandedGroups;
		groupEvents = plan.groupEvents;
		expandedEvents = plan.expandedEvents;
		eventAlerts = plan.eventAlerts;
		groupEventsTokens = {};
		eventAlertsTokens = {};
		groupTriageErrors = clearGroupTriageErrors(groupTriageErrors);
		return plan.reloadGroupKeys;
	}

	async function refreshExpandedAfterMutation(): Promise<void> {
		const reloadKeys = applyExpandedCacheRefreshPlan();
		const epoch = expandedEpoch;
		for (const key of reloadKeys) {
			if (!refreshEpochCurrent(epoch, expandedEpoch)) return;
			if (!expandedGroups[key]) continue;
			const group = groups.find((item) => groupKey(item) === key);
			if (!group) continue;
			await loadGroupEvents(group);
		}
	}

	function collectLoadedAlerts(): AlertItem[] {
		const items: AlertItem[] = [];
		for (const state of Object.values(eventAlerts)) {
			items.push(...state.items);
		}
		return items;
	}

	function findLoadedAlert(alertId: string): AlertItem | null {
		for (const state of Object.values(eventAlerts)) {
			const match = state.items.find((item) => item.alert_id === alertId);
			if (match) return match;
		}
		return null;
	}

	function patchAlertInCaches(
		alertId: string,
		state: Pick<AlertState, 'status' | 'assignee_id' | 'updated_at'>
	): void {
		let changed = false;
		const next: Record<string, EventAlertsState> = {};
		for (const [key, entry] of Object.entries(eventAlerts)) {
			if (entry.items.some((item) => item.alert_id === alertId)) {
				changed = true;
				next[key] = {
					...entry,
					items: entry.items.map((item) =>
						item.alert_id === alertId ? applyStateToAlert(item, state) : item
					)
				};
			} else {
				next[key] = entry;
			}
		}
		if (changed) eventAlerts = next;
	}

	async function loadFirstPage(
		filterOverride?: AlertFilters,
		silent = false
	): Promise<number | null> {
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
			const result = await listAlertGroups({
				limit: GROUP_PAGE_SIZE,
				...buildAlertListQuery(active)
			});
			if (!isLatestRequest(current, requestId)) return null;
			groups = result.items;
			totalGroups = result.total_groups;
			nextCursor = result.next_cursor ?? null;
			firstLoadError = null;
			if (!silent) {
				selectedGroupKeys = reconcileSelectedGroupKeys(selectedGroupKeys, groups);
			}
			if (
				selectedGroupKey !== null &&
				!groups.some((group) => groupKey(group) === selectedGroupKey)
			) {
				selectedGroupKey = null;
			}
			pruneExpandedCaches(groups);
			const loadedAlerts = collectLoadedAlerts();
			if (loadedAlerts.length > 0) {
				pendingAlerts = reconcilePendingAlerts(pendingAlerts, loadedAlerts);
			}
			if (selectedAlert) {
				const state = triageStates[selectedAlert.alert_id];
				if (state) selectedAlert = applyStateToAlert(selectedAlert, state);
			}
			return current;
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return null;
			if (silent) {
				if (!triageError) triageError = `列表刷新失败：${describeApiError(error)}`;
			} else {
				groups = [];
				totalGroups = 0;
				nextCursor = null;
				firstLoadError = describeApiError(error);
			}
			return null;
		} finally {
			// The latest request always ends loading, even when it was a silent
			// refresh that superseded a skeleton-producing initial load.
			if (shouldClearLoading(current, requestId)) loading = false;
		}
	}

	/**
	 * Open the alert named by URL `?alert_id=` (used by the dashboard's recent
	 * events table). Prefer an already-expanded row; otherwise fetch the alert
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
		const existing = findLoadedAlert(id);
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
			const result = await listAlertGroups({
				limit: GROUP_PAGE_SIZE,
				cursor,
				...buildAlertListQuery(filters)
			});
			if (!isLatestRequest(current, requestId)) return;
			const seen = new Set(groups.map(groupKey));
			const fresh = result.items.filter((item) => !seen.has(groupKey(item)));
			groups = [...groups, ...fresh];
			totalGroups = result.total_groups;
			nextCursor = result.next_cursor ?? null;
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
		selectedGroupKeys = [];
		batchError = null;
		batchNotice = null;
		groupTriageErrors = clearGroupTriageErrors(groupTriageErrors);
		groupTriageGeneration += 1;
		const refreshEpoch = expandedEpoch;
		clearPendingAlerts();
		void loadFirstPage(filters).then((ticket) => {
			if (ticket === null || requestId !== ticket) return;
			if (!refreshEpochCurrent(refreshEpoch, expandedEpoch)) return;
			void refreshExpandedAfterMutation();
		});
	}

	// --- group events and raw alerts ---------------------------------------

	function aliveEpoch(epoch: number): boolean {
		return epoch === expandedEpoch;
	}

	async function loadGroupEvents(
		group: AlertGroupItem,
		options: { append?: boolean } = {}
	): Promise<boolean> {
		const key = groupKey(group);
		const epoch = expandedEpoch;
		const token = (groupEventsTokens[key] ?? 0) + 1;
		groupEventsTokens[key] = token;
		const append = options.append ?? false;
		const previous = groupEvents[key];
		const cursor = append ? (previous?.nextCursor ?? null) : null;
		if (append && !cursor) return false;
		const keepItems = append && previous ? previous.items : [];
		groupEvents = {
			...groupEvents,
			[key]: {
				items: keepItems,
				total: previous?.total ?? 0,
				nextCursor: previous?.nextCursor ?? null,
				loading: !append,
				loadingMore: append,
				loaded: previous?.loaded ?? false,
				error: null
			}
		};
		try {
			const result = await listAlertGroupEvents(
				buildGroupEventsQuery(group, filters, {
					limit: GROUP_EVENT_PAGE_SIZE,
					...(append && cursor ? { cursor } : {})
				})
			);
			if (!aliveEpoch(epoch) || groupEventsTokens[key] !== token) return false;
			const baseItems = append ? (groupEvents[key]?.items ?? []) : [];
			const seen = new Set(baseItems.map((event) => event.event_start));
			const fresh = result.items.filter((event) => !seen.has(event.event_start));
			groupEvents = {
				...groupEvents,
				[key]: {
					items: [...baseItems, ...fresh],
					total: result.total_events,
					nextCursor: result.next_cursor ?? null,
					loading: false,
					loadingMore: false,
					loaded: true,
					error: null
				}
			};
			return true;
		} catch (error) {
			if (!aliveEpoch(epoch) || groupEventsTokens[key] !== token) return false;
			const current = groupEvents[key];
			groupEvents = {
				...groupEvents,
				[key]: {
					items: current?.items ?? [],
					total: current?.total ?? 0,
					nextCursor: current?.nextCursor ?? null,
					loading: false,
					loadingMore: false,
					loaded: current?.loaded ?? false,
					error: describeApiError(error)
				}
			};
			return false;
		}
	}

	async function loadEventAlerts(
		group: AlertGroupItem,
		event: Pick<AlertGroupEventItem, 'event_start' | 'event_end'>,
		options: { append?: boolean } = {}
	): Promise<boolean> {
		const gkey = groupKey(group);
		const ekey = groupEventKey(gkey, event.event_start);
		const epoch = expandedEpoch;
		const token = (eventAlertsTokens[ekey] ?? 0) + 1;
		eventAlertsTokens[ekey] = token;
		const append = options.append ?? false;
		const previous = eventAlerts[ekey];
		const cursor = append ? (previous?.nextCursor ?? null) : null;
		const query = buildEventAlertsQuery(group, event, filters);
		if (!query) {
			eventAlerts = {
				...eventAlerts,
				[ekey]: {
					items: [],
					nextCursor: null,
					loading: false,
					loadingMore: false,
					loaded: true,
					error: null
				}
			};
			return true;
		}
		if (append && !cursor) return false;
		const keepItems = append && previous ? previous.items : [];
		eventAlerts = {
			...eventAlerts,
			[ekey]: {
				items: keepItems,
				nextCursor: previous?.nextCursor ?? null,
				loading: !append,
				loadingMore: append,
				loaded: previous?.loaded ?? false,
				error: null
			}
		};
		try {
			const result = await listAlerts({
				...query,
				limit: GROUP_ALERT_PAGE_SIZE,
				...(append && cursor ? { cursor } : {})
			});
			if (!aliveEpoch(epoch) || eventAlertsTokens[ekey] !== token) return false;
			const baseItems = append ? (eventAlerts[ekey]?.items ?? []) : [];
			const seen = new Set(baseItems.map((item) => item.alert_id));
			const fresh = result.items.filter((item) => !seen.has(item.alert_id));
			const items = [...baseItems, ...fresh];
			eventAlerts = {
				...eventAlerts,
				[ekey]: {
					items,
					nextCursor: result.next_cursor ?? null,
					loading: false,
					loadingMore: false,
					loaded: true,
					error: null
				}
			};
			if (result.items.length > 0) {
				triageStates = mergeTriageStates(
					result.items,
					triageStates,
					Object.keys(triageStates)
				);
			}
			return true;
		} catch (error) {
			if (!aliveEpoch(epoch) || eventAlertsTokens[ekey] !== token) return false;
			const current = eventAlerts[ekey];
			eventAlerts = {
				...eventAlerts,
				[ekey]: {
					items: current?.items ?? [],
					nextCursor: current?.nextCursor ?? null,
					loading: false,
					loadingMore: false,
					loaded: current?.loaded ?? false,
					error: describeApiError(error)
				}
			};
			return false;
		}
	}

	function toggleGroup(group: AlertGroupItem): void {
		const key = groupKey(group);
		if (expandedGroups[key]) {
			expandedGroups = { ...expandedGroups, [key]: false };
			return;
		}
		expandedGroups = { ...expandedGroups, [key]: true };
		if (expandedCacheNeedsLoad(groupEvents[key], true)) {
			void loadGroupEvents(group);
		}
	}

	function toggleEvent(
		group: AlertGroupItem,
		event: Pick<AlertGroupEventItem, 'event_start' | 'event_end'>
	): void {
		const ekey = groupEventKey(groupKey(group), event.event_start);
		if (expandedEvents[ekey]) {
			expandedEvents = { ...expandedEvents, [ekey]: false };
			return;
		}
		expandedEvents = { ...expandedEvents, [ekey]: true };
		if (expandedCacheNeedsLoad(eventAlerts[ekey], true)) {
			void loadEventAlerts(group, event);
		}
	}

	// --- selection & drawer -------------------------------------------------

	function bumpStateRequest(id: string): number {
		const next = (stateRequestTokens[id] ?? 0) + 1;
		stateRequestTokens[id] = next;
		return next;
	}

	function preserveSelectedTriageState(): void {
		const keep: Record<string, AlertState> = {};
		const id = selectedAlert?.alert_id;
		if (id && triageStates[id]) keep[id] = triageStates[id];
		triageStates = keep;
	}

	async function refreshState(alert: AlertItem): Promise<AlertState> {
		const id = alert.alert_id;
		const token = bumpStateRequest(id);
		stateLoadingId = id;
		const nextErrors = { ...stateErrorByAlert };
		delete nextErrors[id];
		stateErrorByAlert = nextErrors;
		try {
			const state = await getAlertState(id);
			if (stateRequestTokens[id] !== token) return state;
			triageStates = { ...triageStates, [id]: state };
			if (stateLoadingId === id) stateLoadingId = null;
			return state;
		} catch (error) {
			if (stateRequestTokens[id] === token) {
				stateErrorByAlert = { ...stateErrorByAlert, [id]: describeApiError(error) };
				if (stateLoadingId === id) stateLoadingId = null;
			}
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
			drawerOriginGroupKey = groupKeyForAlert(alert);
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
		const originGroupKey = drawerOriginGroupKey;
		drawerOpen = false;
		drawerOpener = null;
		drawerOriginAlertId = null;
		drawerOriginGroupKey = null;
		if (typeof document === 'undefined') return;
		// Wait for the drawer to unmount (its modalFocus destroy may run first),
		// then return focus to the original trigger or the matching list row.
		void tick().then(() => {
			if (opener && opener.isConnected && !opener.closest('[role="dialog"]')) {
				opener.focus({ preventScroll: true });
				return;
			}
			if (originId) {
				const row = document.querySelector<HTMLElement>(
					`main li button[data-alert-row-id="${CSS.escape(originId)}"]`
				);
				if (row) {
					row.focus({ preventScroll: true });
					return;
				}
			}
			if (originGroupKey) {
				const groupRow = Array.from(
					document.querySelectorAll<HTMLElement>(
						'main li button[data-testid="alert-group-row"]'
					)
				).find((element) => element.dataset.groupKey === originGroupKey);
				if (groupRow) {
					groupRow.focus({ preventScroll: true });
					return;
				}
			}
			const fallback =
				document.querySelector<HTMLElement>('main li button[data-testid="alert-group-row"]') ??
				document.querySelector<HTMLElement>('main li button') ??
				document.querySelector<HTMLElement>('main [data-testid="alerts-heading"]') ??
				document.querySelector<HTMLElement>('main h1[tabindex="-1"]');
			fallback?.focus({ preventScroll: true });
		});
	}

	function selectGroupAt(index: number): void {
		const target = groups[index];
		if (!target) return;
		selectedGroupKey = groupKey(target);
	}

	function setGroupSelection(key: string, selected: boolean): void {
		if (selected) {
			if (!selectedGroupKeys.includes(key)) {
				selectedGroupKeys = [...selectedGroupKeys, key];
			}
		} else {
			selectedGroupKeys = selectedGroupKeys.filter((item) => item !== key);
		}
		batchError = null;
		batchNotice = null;
	}

	function toggleAllPage(event: Event): void {
		const checked = (event.currentTarget as HTMLInputElement).checked;
		selectedGroupKeys = togglePageGroupSelection(selectedGroupKeys, groups, checked);
		batchError = null;
		batchNotice = null;
	}

	function onBatchStatusChange(event: Event): void {
		batchStatus = (event.currentTarget as HTMLSelectElement).value as AlertStateStatus;
		if (batchStatus === 'open') batchAssignee = '';
	}

	function clearBatchSelection(): void {
		selectedGroupKeys = [];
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

	function setGroupTriageError(key: string, message: string | null): void {
		const next = { ...groupTriageErrors };
		if (message === null) delete next[key];
		else next[key] = message;
		groupTriageErrors = next;
	}

	async function performGroupTriage(
		group: AlertGroupItem,
		status: AlertStateStatus,
		noteOverride?: string
	): Promise<boolean> {
		const key = groupKey(group);
		if (!canWrite) {
			triageError = readOnlyMessage;
			setGroupTriageError(key, readOnlyMessage);
			return false;
		}
		if (groupTriageBusyKeys[key]) return false;
		const note = noteOverride ?? groupNotes[key] ?? '';
		const noteValidation = note.trim() ? validateNote(note) : null;
		if (noteValidation) {
			triageError = noteValidation;
			setGroupTriageError(key, noteValidation);
			return false;
		}
		if (
			batchNeedsEmptyNoteConfirm(note) &&
			typeof confirm === 'function' &&
			!confirm(EMPTY_NOTE_CONFIRM)
		) {
			return false;
		}
		const token = (groupTriageTokens[key] ?? 0) + 1;
		groupTriageTokens[key] = token;
		const generation = groupTriageGeneration;
		groupTriageBusyKeys = { ...groupTriageBusyKeys, [key]: true };
		setGroupTriageError(key, null);
		triageError = null;
		triageNotice = null;
		try {
			const result = await setAlertGroupsState(
				buildGroupStateRequest([group], filters, status, note)
			);
			if (
				!mutationGuardCurrent(
					token,
					groupTriageTokens[key] ?? 0,
					generation,
					groupTriageGeneration
				)
			) {
				return false;
			}
			triageNotice = `${triageNoticeLabel(status)}（更新 ${formatNumber(result.updated)} 条告警）`;
			groupNotes = { ...groupNotes, [key]: '' };
			selectedGroupKeys = removeSelectedGroupKeys(selectedGroupKeys, [key]);
			// The group response has no per-alert timestamps/assignees; keep
			// the selected drawer state but drop other cached alert states.
			preserveSelectedTriageState();
			await loadFirstPage(undefined, true);
			await refreshExpandedAfterMutation();
			if (selectedAlert && drawerOpen) {
				void refreshState(selectedAlert).catch(() => {});
			}
			return true;
		} catch (error) {
			if (
				mutationGuardCurrent(
					token,
					groupTriageTokens[key] ?? 0,
					generation,
					groupTriageGeneration
				)
			) {
				const message = groupStateErrorMessage(error);
				triageError = message;
				setGroupTriageError(key, message);
			}
			return false;
		} finally {
			if (groupTriageTokens[key] === token) {
				const next = { ...groupTriageBusyKeys };
				delete next[key];
				groupTriageBusyKeys = next;
			}
		}
	}

	async function submitBatchGroupTriage(): Promise<void> {
		if (!canWrite) {
			batchError = readOnlyMessage;
			return;
		}
		if (batchBusy) return;
		const keys = [...selectedGroupKeys];
		const validation = groupBatchValidationError(keys.length);
		if (validation) {
			batchError = validation;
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
			!confirm(EMPTY_NOTE_CONFIRM)
		) {
			return;
		}
		const resolved = resolveSelectedGroupSelectors(keys);
		if (resolved.invalidKeys.length > 0) {
			selectedGroupKeys = removeSelectedGroupKeys(selectedGroupKeys, resolved.invalidKeys);
			batchError = `已移除 ${formatNumber(resolved.invalidKeys.length)} 个失效的已选告警组，请重新确认后提交`;
			return;
		}
		const selectedGroups = resolved.groups;
		const generation = groupTriageGeneration;
		batchBusy = true;
		batchError = null;
		batchNotice = null;
		try {
			const result = await setAlertGroupsState(
				buildGroupStateRequest(selectedGroups, filters, batchStatus, batchNote, batchAssignee)
			);
			if (!mutationGuardCurrent(0, 0, generation, groupTriageGeneration)) return;
			batchNotice = `已批量更新 ${formatNumber(selectedGroups.length)} 个告警组，共 ${formatNumber(result.updated)} 条告警`;
			batchNote = '';
			batchAssignee = '';
			selectedGroupKeys = [];
			groupTriageErrors = clearGroupTriageErrors(groupTriageErrors);
			preserveSelectedTriageState();
			await loadFirstPage(undefined, true);
			await refreshExpandedAfterMutation();
			if (selectedAlert && drawerOpen) {
				void refreshState(selectedAlert).catch(() => {});
			}
		} catch (error) {
			if (mutationGuardCurrent(0, 0, generation, groupTriageGeneration)) {
				batchError = groupStateErrorMessage(error, { batch: true });
			}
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
			bumpStateRequest(id);
			if (stateLoadingId === id) stateLoadingId = null;
			const nextErrors = { ...stateErrorByAlert };
			delete nextErrors[id];
			stateErrorByAlert = nextErrors;
			triageStates = { ...triageStates, [id]: updated };
			patchAlertInCaches(id, updated);
			if (selectedAlert && selectedAlert.alert_id === id) {
				selectedAlert = applyStateToAlert(selectedAlert, updated);
			}
			triageNotice = triageNoticeLabel(status);
			await loadFirstPage(undefined, true);
			await refreshExpandedAfterMutation();
			if (selectedAlert && selectedAlert.alert_id === id) {
				selectedAlert = applyStateToAlert(selectedAlert, updated);
			}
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
			hasSelection: selectedGroupKey !== null,
			selectedIndex,
			count: groups.length,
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
				selectGroupAt(action.index);
				break;
			case 'openDetail': {
				const group = groups.find((item) => groupKey(item) === selectedGroupKey);
				if (group) toggleGroup(group);
				break;
			}
			case 'triage': {
				const group = groups.find((item) => groupKey(item) === selectedGroupKey);
				if (group) void performGroupTriage(group, action.status);
				break;
			}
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
			<h1
				class="text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink"
				data-testid="alerts-heading"
				tabindex="-1"
			>
				告警处置
			</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				告警组视图 · 筛选条件同步 URL · 点击组行展开事件，再展开事件查看原始告警
				<kbd class="num border border-line bg-surface px-1 text-[11px]">/</kbd> 搜索
				<kbd class="num border border-line bg-surface px-1 text-[11px]">j/k</kbd> 选组
				<kbd class="num border border-line bg-surface px-1 text-[11px]">Enter</kbd> 展开/收起组
				<kbd class="num border border-line bg-surface px-1 text-[11px]">a</kbd>/<kbd
					class="num border border-line bg-surface px-1 text-[11px]">c</kbd
				> 整组确认/关闭
				<kbd class="num border border-line bg-surface px-1 text-[11px]">Esc</kbd> 关闭抽屉
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="inline-flex items-center gap-1.5 text-[12px] text-ink-3">
				<span class="h-1.5 w-1.5 rounded-full {streamStatusDot[streamStatus]}"></span>
				{streamStatusLabel[streamStatus]}
			</span>
			<span class="text-[12px] text-ink-3">
				已加载 {formatNumber(groups.length)} 组{#if totalGroups > groups.length} / 共
					{formatNumber(totalGroups)} 组{/if}
			</span>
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
		title="待处理与状态计数按已加载告警条数汇总；严重级别按组内最高级别折算"
	>
		<div class="min-w-0 px-4 py-2">
			<div class="flex items-baseline gap-2">
				<span class="text-[12px] leading-snug text-ink-3">待处理</span>
				<span class="text-[11px] leading-snug text-ink-3">当前已加载告警条数</span>
			</div>
			<p
				class="num text-[28px] leading-8 font-semibold {statusCounts.open > 0
					? 'text-ink'
					: 'text-ink-3'}"
			>
				{formatNumber(statusCounts.open)}
			</p>
		</div>
		<div
			class="min-w-[12rem] flex-1 px-4 py-2"
			title="严重级别按组内最高级别折算：每组的全部告警计入该组最高级别，并非逐条告警精确分布"
			aria-label="组最高级别构成（按组内最高严重级别、以告警条数折算）"
		>
			<p class="text-[11px] leading-snug text-ink-3">
				组最高级别构成 · 按告警条数折算（非逐条告警精确分布）
			</p>
			<div class="mt-1 flex h-2 w-full bg-line" aria-hidden="true">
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
				严重级别按组内最高级别折算，每组的全部告警条数计入该组最高级别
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

		{#if filters.cidr}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-primary-line border-l-[3px] border-l-primary bg-primary-tint px-2.5 py-1.5 text-[12px] text-primary"
				data-testid="alert-cidr-filter"
			>
				<span class="min-w-0 break-words">
					已应用 CIDR 筛选：<span class="num">{filters.cidr}</span>（匹配来源或目标 IP；由链接或 URL 传入）
				</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary shrink-0"
					onclick={clearCidrFilter}
				>
					清除 CIDR
				</button>
			</div>
		{/if}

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
				<span class="field-label">协议</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="精确匹配，如 TCP 或 UDP"
					value={draft.proto}
					oninput={(event) => onTextFilterInput('proto', event)}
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

		<div class="flex flex-wrap items-center gap-2">
			<label
				class="check-row min-w-0"
				title="仅显示关联流内容（请求或响应）命中高危内容的告警，误报不计"
			>
				<input
					type="checkbox"
					class="checkbox mt-0.5"
					data-testid="filter-host-compromised"
					checked={draft.host_compromised}
					onchange={(event) => {
						draft.host_compromised = (event.currentTarget as HTMLInputElement).checked;
						applyNow();
					}}
				/>
				<span class="min-w-0">仅看失陷主机</span>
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
	{:else if filterError && groups.length === 0}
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
	{:else if groups.length === 0 && !nextCursor}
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
	{:else if groups.length === 0}
		<div class="panel p-6 text-center">
			<p class="text-[13px] font-medium text-ink">当前页没有匹配的告警</p>
			<p class="mt-1 text-[12px] text-ink-3">可继续加载后续告警组记录。</p>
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
					{loadingMore ? '加载中…' : '继续加载'}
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
				{#if columnPrefs.severity}
					<span data-column="severity" title={GROUP_SEVERITY_HINT}>级别</span>
				{/if}
				{#if columnPrefs.signature}<span data-column="signature">规则签名</span>{/if}
				{#if columnPrefs.count}
					<span
						data-column="count"
						class="num leading-tight whitespace-normal"
						title={GROUP_COUNT_HINT}
						aria-label={`事件与告警条数：${GROUP_COUNT_HINT}`}>事件 / 告警</span
					>
				{/if}
				{#if columnPrefs.endpoints}
					<span data-column="endpoints" class="num">源 → 目的</span>
				{/if}
				{#if columnPrefs.protocol}
					<span data-column="protocol" class="num">协议</span>
				{/if}
				{#if columnPrefs.status}
					<span data-column="status" title={GROUP_STATUS_HINT}>处置状态</span>
				{/if}
				{#if columnPrefs.assignee}<span data-column="assignee">负责人 / 更新时间</span>{/if}
			</div>

			<ul class="divide-y divide-line">
				{#each groups as group, groupIndex (groupKey(group))}
					{@const gkey = groupKey(group)}
					{@const triage = groupTriageSummaries[gkey]}
					{@const primaryRule =
						group.rules.length > 0 ? groupRuleDisplay(group.rules[0]) : null}
					{@const expanded = expandedGroups[gkey] ?? false}
					{@const eventsState = groupEvents[gkey]}
					{@const selected = selectedGroupKey === gkey}
					{@const batchSelected = selectedGroupKeys.includes(gkey)}
					{@const latestText = formatTimestamp(group.last_ts)}
					{@const firstText = formatTimestamp(group.first_ts)}
					{@const groupTimeSame = latestText === firstText}
					{@const groupTimeTitle = groupTimeSame
						? `最近 ${latestText}`
						: `最近 ${latestText} / 首次 ${firstText}`}
					{@const protocolText = formatProtocolValue(group.proto)}
					{@const endpointText = formatGroupEndpoints(group)}
					{@const panelId = `alert-group-panel-${groupIndex}`}
					<li
						class="relative min-w-0 transition-colors duration-150 {selected
							? 'bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]'
							: 'hover:bg-row-hover'}"
						data-testid="alert-group-item"
						data-group-key={gkey}
					>
						<span
							aria-hidden="true"
							class="absolute top-0 left-0 h-full w-[3px] {severityBandClass(
								group.severity
							)} {!triage.mixed &&
							(triage.status === 'closed' || triage.status === 'false_positive')
								? 'opacity-[0.35]'
								: ''}"
						></span>
						<div class="flex min-w-0 items-start gap-2 px-3 py-1.5 md:min-h-11 md:items-center">
							<input
								type="checkbox"
								class="chk-input mt-1 h-3.5 w-3.5 shrink-0 accent-primary md:mt-0"
								aria-label={`选择告警组 ${primaryRule?.label ?? endpointText}`}
								checked={batchSelected}
								onchange={(event) =>
									setGroupSelection(
										gkey,
										(event.currentTarget as HTMLInputElement).checked
									)}
							/>
							<button
								type="button"
								class="flex min-w-0 flex-1 flex-wrap items-start gap-x-2 gap-y-1 text-left md:grid md:items-center md:gap-3"
								style="grid-template-columns: {gridTemplate}"
								aria-expanded={expanded}
								aria-controls={panelId}
								aria-current={selected ? 'true' : undefined}
								title={expanded ? '收起事件' : '展开事件'}
								data-testid="alert-group-row"
								data-group-key={gkey}
								onclick={() => toggleGroup(group)}
							>
								<span class="sr-only">{expanded ? '收起事件' : '展开事件'}</span>

								{#if columnPrefs.time}
									<span
										data-column="time"
										class="hidden min-w-0 md:block"
										title={groupTimeTitle}
									>
										<span class="num block text-[11px] leading-4 text-ink-3"
											>{latestText.slice(0, 10)}</span
										>
										<span class="num block text-[12px] leading-4 text-ink-2"
											>{latestText.slice(11)}</span
										>
										{#if !groupTimeSame}
											<span
												class="num block truncate text-[10px] leading-3 text-ink-3"
												title={`首次 ${firstText}`}>首次 {firstText}</span
											>
										{/if}
									</span>
								{/if}

								{#if columnPrefs.severity}
									<span
										data-column="severity"
										class="flex w-fit shrink-0 items-center gap-1"
									>
										<span
											class="badge {severityBadge(group.severity).className}"
											title={GROUP_SEVERITY_HINT}
											aria-label={`组内最高严重级别：${severityBadge(group.severity).label}`}
										>
											{severityBadge(group.severity).label}
										</span>
									</span>
								{/if}

								{#if columnPrefs.signature}
									<div data-column="signature" class="min-w-0">
										<div class="min-w-0 space-y-0.5">
											{#if group.host_compromised}
												<div
													class="hidden min-w-0 flex-wrap items-center gap-1.5 md:flex"
												>
													<span
														class="badge shrink-0 {hostCompromisedBadge().className}"
														title={HOST_COMPROMISED_HINT}
														data-testid="alert-group-host-compromised"
													>
														{hostCompromisedBadge().label}
													</span>
												</div>
											{/if}
											{#each group.rules as rule (groupRuleDisplay(rule).key)}
												{@const ruleInfo = groupRuleDisplay(rule)}
												<div
													data-testid="alert-group-rule"
													class="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5"
												>
													<span
														data-testid="alert-signature-label"
														class="min-w-0 break-words text-[13px] leading-[18px] {group.severity ===
															1 || group.severity === 2
															? 'font-medium text-ink'
															: 'text-ink'}"
														title={ruleInfo.title}
													>
														{ruleInfo.label}
													</span>
													<span
														data-testid="alert-group-rule-source"
														class="badge border border-line bg-sunken text-[11px]"
													>
														{ruleInfo.sourceLabel}
													</span>
													<span class="num text-[11px] leading-4 text-ink-3">
														{ruleInfo.countLabel}
													</span>
												</div>
											{/each}
										</div>
									</div>
								{/if}

								{#if columnPrefs.count}
									<div
										data-column="count"
										title={GROUP_COUNT_HINT}
										class="hidden min-w-0 flex-col gap-0.5 md:flex"
									>
										<span
											class="badge w-fit border border-line bg-sunken text-[11px]"
										>
											事件 ×{formatNumber(group.event_count)}
										</span>
										<span class="num text-[11px] leading-4 text-ink-3">
											告警 {formatNumber(group.alert_count)} 条
										</span>
									</div>
								{/if}

								{#if columnPrefs.endpoints}
									<div data-column="endpoints" class="hidden min-w-0 md:block">
										<p
											class="num truncate text-[12px] text-ink-2"
											title={endpointText}
										>
											{endpointText}
										</p>
										<p class="truncate text-[11px] text-ink-3">
											传感器 {group.sensor_id}
										</p>
									</div>
								{/if}

								{#if columnPrefs.protocol}
									<span
										data-column="protocol"
										class="num hidden min-w-0 truncate text-[12px] leading-4 text-ink-2 md:block"
										title={protocolText}
									>
										{protocolText}
									</span>
								{/if}

								{#if columnPrefs.status}
									<span
										data-column="status"
										title={GROUP_STATUS_HINT}
										class="hidden w-fit max-w-full flex-col gap-0.5 md:flex"
									>
										<span class="flex items-center gap-1.5">
											<span
												class="h-1.5 w-1.5 shrink-0 rounded-full {groupStatusDot(
													triage
												)}"
											></span>
											<span class="text-[12px] text-ink">{triage.label}</span>
										</span>
										{#if triage.mixed}
											<span
												data-testid="alert-group-mixed-detail"
												class="num break-words text-[10px] leading-3 text-ink-3"
											>
												{triage.detail}
											</span>
										{/if}
									</span>
								{/if}

								{#if columnPrefs.assignee}
									<span
										data-column="assignee"
										class="hidden min-w-0 text-[12px] text-ink-3 md:block"
										title="告警组视图按组汇总，负责人请展开后在单条告警查看"
									>
										—
									</span>
								{/if}
								<p
									data-testid="alert-group-mobile-summary"
									class="mt-1 flex basis-full flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-ink-3 md:hidden"
								>
									{#if group.host_compromised}
										<span
											class="badge shrink-0 {hostCompromisedBadge().className}"
											title={HOST_COMPROMISED_HINT}
											data-testid="alert-group-mobile-host-compromised"
										>
											{hostCompromisedBadge().label}
										</span>
									{/if}
									{#if columnPrefs.time}
										<span class="num" title={groupTimeTitle}>{latestText}</span>
										{#if !groupTimeSame}
											<span class="num">首次 {firstText}</span>
										{/if}
									{/if}
									{#if columnPrefs.endpoints}
										<span class="num break-all">{endpointText}</span>
									{/if}
									{#if columnPrefs.protocol}
										<span>{protocolText}</span>
									{/if}
									{#if columnPrefs.count}
										<span
											data-testid="alert-group-mobile-count"
											class="badge border border-line bg-sunken text-[11px]"
											title={GROUP_COUNT_HINT}
										>
											事件 ×{formatNumber(group.event_count)}
										</span>
										<span class="num" title={GROUP_COUNT_HINT}>
											告警 {formatNumber(group.alert_count)} 条
										</span>
									{/if}
									{#if columnPrefs.status}
										<span
											data-testid="alert-group-mobile-status"
											title={GROUP_STATUS_HINT}
											class="inline-flex flex-wrap items-center gap-1.5 text-[11px] font-medium text-ink"
										>
											<span
												class="h-1.5 w-1.5 shrink-0 rounded-full {groupStatusDot(
													triage
												)}"
											></span>
											<span>{triage.label}</span>
											{#if triage.mixed}
												<span class="font-normal text-ink-2">{triage.detail}</span>
											{/if}
										</span>
									{/if}
									{#if columnPrefs.assignee}
										<span>—</span>
									{/if}
								</p>
							</button>
						</div>

						{#if expanded}
							<div
								id={panelId}
								class="min-w-0 border-t border-line bg-sunken px-3 py-2 md:pl-9"
								data-testid="alert-group-expanded"
							>
								<div
									class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5 pb-2"
									data-testid="alert-group-actions"
								>
									<span class="text-[12px] font-medium text-ink-2">整组处置</span>
									{#if canWrite}
										{#each GROUP_STATUS_ACTIONS as action (action.status)}
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												data-testid={`alert-group-action-${action.status}`}
												disabled={groupTriageBusyKeys[gkey] === true}
												onclick={() =>
													void performGroupTriage(group, action.status)}
											>
												{action.label}
											</button>
										{/each}
										<input
											type="text"
											class="input h-8 min-w-0 flex-1 basis-48"
											placeholder="备注（可选，留空将清空原备注）"
											aria-label="整组处置备注"
											value={groupNotes[gkey] ?? ''}
											oninput={(event) => {
												groupNotes = {
													...groupNotes,
													[gkey]: (event.currentTarget as HTMLInputElement).value
												};
											}}
										/>
										{#if groupTriageBusyKeys[gkey]}
											<span class="text-[11px] text-ink-3">处置中…</span>
										{/if}
									{:else}
										<span class="text-[11px] text-ink-3">{readOnlyMessage}</span>
									{/if}
								</div>
								{#if groupTriageErrors[gkey]}
									<p
										class="mb-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
										role="alert"
										data-testid="alert-group-action-error"
									>
										整组处置失败：{groupTriageErrors[gkey]}
									</p>
								{/if}

								{#if !eventsState || (eventsState.loading && eventsState.items.length === 0)}
									<p class="text-[12px] text-ink-3" data-testid="alert-group-events-loading">
										正在加载事件…
									</p>
								{:else if eventsState.error && eventsState.items.length === 0}
									<div
										class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
										role="alert"
									>
										<span class="break-words">事件加载失败：{eventsState.error}</span>
										<button
											type="button"
											class="btn btn-sm btn-secondary"
											onclick={() => void loadGroupEvents(group)}
										>
											重试
										</button>
									</div>
								{:else if eventsState.items.length === 0}
									<p class="text-[12px] text-ink-3" data-testid="alert-group-events-empty">
										当前筛选范围内该组没有事件。
									</p>
								{:else}
									<div class="min-w-0" data-testid="alert-group-events">
										<p class="pb-1 text-[11px] leading-4 text-ink-3">
											共 {formatNumber(eventsState.total)} 个事件 · 按时间倒序
										</p>
										<ul class="divide-y divide-line border-y border-line bg-surface">
											{#each eventsState.items as event, eventIndex (event.event_start)}
												{@const ekey = groupEventKey(gkey, event.event_start)}
												{@const eventTime = formatEventTime(event)}
												{@const eventOpen = expandedEvents[ekey] ?? false}
												{@const alertsState = eventAlerts[ekey]}
												{@const eventPanelId = `alert-event-panel-${groupIndex}-${eventIndex}`}
												<li class="min-w-0">
													<button
														type="button"
														class="flex w-full min-w-0 flex-wrap items-start gap-x-2 gap-y-1 px-2 py-1.5 text-left transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none"
														aria-expanded={eventOpen}
														aria-controls={eventPanelId}
														data-testid="alert-group-event-row"
														onclick={() => toggleEvent(group, event)}
													>
														<span
															class="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center text-ink-3"
															aria-hidden="true"
														>
															<svg
																viewBox="0 0 12 12"
																width="12"
																height="12"
																fill="none"
																stroke="currentColor"
																stroke-width="1.5"
																stroke-linecap="square"
																class={eventOpen ? 'rotate-90' : ''}
															>
																<path d="M4 2l4 4-4 4" />
															</svg>
														</span>
														<span
															data-testid="alert-group-event-time"
															class="num shrink-0 text-[12px] leading-4 text-ink-2"
															title={eventTime.title}
														>
															{eventTime.label}
														</span>
														<span
															class="badge shrink-0 border border-line bg-sunken text-[11px]"
														>
															告警 {formatNumber(event.alert_count)} 条
														</span>
														<span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-1.5 gap-y-0.5">
															{#each event.rules as rule (groupRuleDisplay(rule).key)}
																{@const ruleInfo = groupRuleDisplay(rule)}
																<span
																	data-testid="alert-group-event-rule"
																	class="inline-flex min-w-0 flex-wrap items-center gap-x-1"
																>
																	<span
																		class="min-w-0 break-words text-[12px] text-ink"
																		title={ruleInfo.title}
																	>
																		{ruleInfo.label}
																	</span>
																	<span
																		class="badge border border-line bg-sunken text-[11px]"
																	>
																		{ruleInfo.sourceLabel}
																	</span>
																	<span class="num text-[11px] text-ink-3">
																		{ruleInfo.countLabel}
																	</span>
																</span>
															{/each}
														</span>
													</button>

													{#if eventOpen}
														<div
															id={eventPanelId}
															class="ml-5 border-t border-line pl-3"
															data-testid="alert-group-event-alerts"
														>
															{#if !alertsState || (alertsState.loading && alertsState.items.length === 0)}
																<p class="py-2 text-[12px] text-ink-3">
																	正在加载原始告警…
																</p>
															{:else if alertsState.error && alertsState.items.length === 0}
																<div
																	class="my-2 flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
																	role="alert"
																>
																	<span class="break-words">
																		原始告警加载失败：{alertsState.error}
																	</span>
																	<button
																		type="button"
																		class="btn btn-sm btn-secondary"
																		onclick={() =>
																			void loadEventAlerts(group, event)}
																	>
																		重试
																	</button>
																</div>
															{:else if alertsState.items.length === 0}
																<p class="py-2 text-[12px] text-ink-3">
																	该事件内没有匹配的告警。
																</p>
															{:else}
																<ul class="divide-y divide-line">
																	{#each alertsState.items as alert (alertKey(alert))}
																		{@const stateInfo = triageStates[alert.alert_id]}
																		{@const status = resolveTriageStatus(
																			stateInfo?.status,
																			alert.triage_status
																		)}
																		{@const statusMeta = triageStatusMeta(status)}
																		{@const alertRowKey = alertKey(alert)}
																		{@const selectedAlertRow = selectedKey === alertRowKey}
																		{@const alertProtocolText = protocolLabel(alert)}
																		<li class="relative min-w-0">
																			<span
																				aria-hidden="true"
																				class="absolute top-0 left-0 h-full w-[3px] {severityBandClass(
																					alert.severity
																				)}"
																			></span>
																			<button
																				type="button"
																				class="flex w-full min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 py-1.5 pr-2 pl-2 text-left transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none {selectedAlertRow
																					? 'bg-primary-tint'
																					: ''}"
																				data-testid="alert-group-alert-row"
																				data-alert-row-id={alert.alert_id}
																				aria-current={selectedAlertRow ? 'true' : undefined}
																				onclick={() => openAlert(alert)}
																			>
																				<span
																					class="badge shrink-0 {severityBadge(
																						alert.severity
																					).className}"
																				>
																					{severityBadge(alert.severity).label}
																				</span>
																				{#if alert.host_compromised}
																					<span
																						class="badge shrink-0 {hostCompromisedBadge().className}"
																						title={HOST_COMPROMISED_HINT}
																						data-testid="alert-host-compromised"
																					>
																						{hostCompromisedBadge().label}
																					</span>
																				{/if}
																				<span class="num shrink-0 text-[11px] text-ink-2">
																					{formatTimestamp(alert.ts)}
																				</span>
																				<span
																					data-testid="alert-signature-label"
																					class="min-w-0 flex-1 break-words text-[12px] text-ink"
																					title={signatureTitle(
																						alert.signature,
																						alert.signature_zh
																					)}
																				>
																					{signatureLabel(
																						alert.signature,
																						alert.signature_zh
																					)}
																				</span>
																				<span class="num min-w-0 break-all text-[11px] text-ink-3">
																					{formatAlertEndpoints(alert)}
																				</span>
																				<span
																					data-testid="alert-group-alert-protocol"
																					class="num shrink-0 text-[11px] leading-4 text-ink-2 whitespace-nowrap"
																					title={alertProtocolText}
																				>
																					{alertProtocolText}
																				</span>
																				<span
																					class="inline-flex shrink-0 items-center gap-1 text-[11px] text-ink"
																				>
																					<span
																						class="h-1.5 w-1.5 shrink-0 rounded-full {statusDot[
																							status
																						]}"
																					></span>
																					{statusMeta.label}
																				</span>
																				{#if alert.event_type}
																					<span class="text-[11px] text-ink-3">
																						{eventTypeLabel(alert.event_type)}
																					</span>
																				{/if}
																			</button>
																		</li>
																	{/each}
																</ul>
																{#if alertsState.error}
																	<div
																		class="flex flex-wrap items-center justify-between gap-2 py-1.5 text-[12px] text-danger"
																		role="alert"
																	>
																		<span class="break-words">
																			加载更多失败：{alertsState.error}
																		</span>
																		<button
																			type="button"
																			class="btn btn-sm btn-secondary"
																			onclick={() =>
																				void loadEventAlerts(group, event, {
																					append: true
																				})}
																		>
																			重试
																		</button>
																	</div>
																{:else if alertsState.nextCursor}
																	<div class="py-1.5">
																		<button
																			type="button"
																			class="btn btn-sm btn-ghost"
																			disabled={alertsState.loadingMore}
																			onclick={() =>
																				void loadEventAlerts(group, event, {
																					append: true
																				})}
																		>
																			{alertsState.loadingMore
																				? '加载中…'
																				: '加载更多原始告警'}
																		</button>
																	</div>
																{/if}
															{/if}
														</div>
													{/if}
												</li>
											{/each}
										</ul>
										{#if eventsState.error}
											<div
												class="mt-2 flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
												role="alert"
											>
												<span class="break-words">事件加载失败：{eventsState.error}</span>
												<button
													type="button"
													class="btn btn-sm btn-secondary"
													onclick={() =>
														void loadGroupEvents(group, { append: true })}
												>
													重试
												</button>
											</div>
										{:else if eventsState.nextCursor}
											<div class="pt-1.5">
												<button
													type="button"
													class="btn btn-sm btn-ghost"
													disabled={eventsState.loadingMore}
													onclick={() =>
														void loadGroupEvents(group, { append: true })}
												>
													{eventsState.loadingMore ? '加载中…' : '加载更多事件'}
												</button>
											</div>
										{/if}
									</div>
								{/if}
							</div>
						{/if}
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
			data-testid="alert-group-batch-bar"
			class="sticky bottom-0 z-20 flex flex-wrap items-center justify-between gap-2 border-x border-b border-line bg-surface px-3 py-2 {selectedGroupKeys.length >
			0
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
					<span>全选已加载（{formatNumber(groups.length)} 组）</span>
				</label>
				<span class="text-ink-3">
					已选
					<span class="num">{formatNumber(selectedGroupKeys.length)}</span>
					组
				</span>
				{#if selectedGroupKeys.length > MAX_GROUP_BATCH}
					<span class="text-danger" role="alert" data-testid="alert-group-batch-limit">
						单次批量处置最多 {MAX_GROUP_BATCH} 个告警组，请减少选择
					</span>
				{/if}
				{#if selectedGroupKeys.length > 0}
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
						data-testid="alert-group-batch-submit"
						disabled={batchBusy ||
							selectedGroupKeys.length === 0 ||
							selectedGroupKeys.length > MAX_GROUP_BATCH}
						onclick={() => void submitBatchGroupTriage()}
					>
						{batchBusy ? '批量处置中…' : `批量处置（${selectedGroupKeys.length} 组）`}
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
