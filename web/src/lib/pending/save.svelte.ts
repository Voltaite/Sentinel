import {
	api as apiClient,
	applyNtpToHost,
	applySettings,
	getServiceOperation,
	getSettings,
	importSettings,
	listSettingsVersions,
	patchSettings,
	probeHealth,
	reloadSuricataRules,
	resyncNtp,
	restartSentinel,
	rollbackSettings,
	testSyslog
} from '../api/client';
import { refreshSession } from '../auth/session';
import { cancellableSleep } from '../system/control';
import type { ExecutorApi, ExecutorOptions } from './executor';
import {
	continuePendingRestartWait,
	executePendingSave,
	retryPendingRestartCheck
} from './executor';
import { isBusySaveState } from './queue-core';
import {
	bumpRevision,
	pendingState,
	removeFailedItems,
	resetFailedForRetry,
	setGlobalNotice,
	setProgress,
	setRestartWatch,
	setSummary
} from './queue.svelte';

interface ActiveRun {
	promise: Promise<void>;
	epoch: number;
}

let activeRun: ActiveRun | null = null;
let restartCheckEpoch: number | null = null;

function currentActiveRun(): Promise<void> | null {
	if (!activeRun) return null;
	if (activeRun.epoch !== pendingState.resetEpoch) {
		activeRun = null;
		return null;
	}
	return activeRun.promise;
}

function restartCheckPending(): boolean {
	if (!pendingState.restartCheckInFlight) return false;
	if (
		restartCheckEpoch !== null &&
		restartCheckEpoch !== pendingState.resetEpoch
	) {
		pendingState.restartCheckInFlight = false;
		restartCheckEpoch = null;
		return false;
	}
	return true;
}

function singleFlight(task: () => Promise<void>): Promise<void> {
	const existing = currentActiveRun();
	if (existing) return existing;
	const epoch = pendingState.resetEpoch;
	const run = task().finally(() => {
		if (activeRun?.promise === run) activeRun = null;
	});
	activeRun = { promise: run, epoch };
	return run;
}

function guardedRestartCheck(task: () => Promise<void>): Promise<void> {
	const existing = currentActiveRun();
	if (existing) return existing;
	if (restartCheckPending()) return Promise.resolve();
	const epoch = pendingState.resetEpoch;
	pendingState.restartCheckInFlight = true;
	restartCheckEpoch = epoch;
	return singleFlight(async () => {
		try {
			await task();
		} finally {
			if (pendingState.resetEpoch === epoch) {
				pendingState.restartCheckInFlight = false;
				if (restartCheckEpoch === epoch) restartCheckEpoch = null;
			}
		}
	});
}

function createExecutorApi(): ExecutorApi {
	return {
		getSettings: () => getSettings(apiClient),
		patchSettings: (patch) => patchSettings(patch, apiClient),
		applySettings: (options) => applySettings(options ?? {}, apiClient),
		importSettings: (request) => importSettings(request, apiClient),
		rollbackSettings: (version) => rollbackSettings(version, apiClient),
		listSettingsVersions: (options) => listSettingsVersions(options ?? {}, apiClient),
		restartSentinel: (options) => restartSentinel(apiClient, options),
		getServiceOperation: (id, options) => getServiceOperation(id, apiClient, options),
		probeHealth: (options) => probeHealth(apiClient, options),
		testSyslog: () => testSyslog(apiClient),
		applyNtpToHost: () => applyNtpToHost(apiClient),
		resyncNtp: () => resyncNtp(apiClient),
		reloadSuricataRules: (options) => reloadSuricataRules(apiClient, options)
	};
}

function executorOptions(extra: Partial<ExecutorOptions> = {}): ExecutorOptions {
	return {
		api: createExecutorApi(),
		state: pendingState,
		now: () => Date.now(),
		sleep: (ms) => cancellableSleep(ms),
		isOnline: () =>
			typeof navigator !== 'undefined' && typeof navigator.onLine === 'boolean'
				? navigator.onLine
				: undefined,
		refreshSession: async () => {
			await refreshSession();
		},
		...extra
	};
}

/**
 * Execute the staged queue. Busy states and concurrent calls are guarded by a
 * single-flight Promise. A restart timeout that was already accepted resumes
 * waiting instead of sending another restart request.
 */
export function startSave(): Promise<void> {
	const existing = currentActiveRun();
	if (existing) return existing;
	if (restartCheckPending()) return Promise.resolve();
	if (isBusySaveState(pendingState.saveState)) return Promise.resolve();
	const watch = pendingState.restartWatch;
	if (
		watch?.accepted &&
		(watch.status === 'timed_out' || watch.status === 'paused')
	) {
		return continueRestartWait();
	}
	return singleFlight(async () => {
		resetFailedForRetry();
		setGlobalNotice(null);
		setSummary(null);
		setProgress({ restartOutageNote: null, operation: null });
		setRestartWatch(null);
		await executePendingSave(executorOptions());
	});
}

/** Retry all failed/blocked items; identical to starting a save run. */
export function retryFailedItems(): Promise<void> {
	return startSave();
}

/** Drop failed/blocked items from the queue without touching staged work. */
export function discardFailedItems(): void {
	removeFailedItems();
}

/** Bump affected data revisions and quietly recheck the settings baseline. */
export async function refreshBaseline(): Promise<void> {
	bumpRevision('settings');
	bumpRevision('ntp');
	bumpRevision('service');
	try {
		await getSettings(apiClient);
	} catch {
		// Network/session failures are handled by the shared API layer; the
		// baseline refresh never touches the pending queue.
	}
}

/** Keep waiting for an accepted restart without sending a second POST. */
export function continueRestartWait(): Promise<void> {
	return guardedRestartCheck(async () => {
		await continuePendingRestartWait(executorOptions());
	});
}

/** Probe health once; recover and continue remaining items when back up. */
export function retryRestartCheck(): Promise<void> {
	return guardedRestartCheck(async () => {
		await retryPendingRestartCheck(executorOptions());
	});
}

// Extension note for later slices: add handlers to ExecutorOptions.actionHandlers
// (or pass businessStage/ruleTasksStage/credentialsStage through executorOptions)
// rather than hard-coding new domains into the store or executor.
