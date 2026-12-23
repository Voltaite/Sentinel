import {
	applyBumpRevision,
	applyClearAll,
	applyClearLocate,
	applyEnqueueAction,
	applyRemoveFailedItems,
	applyRemoveItem,
	applyRemoveItems,
	applyRequestLocate,
	applyResetFailedForRetry,
	applyResetForLogout,
	applySetGlobalNotice,
	applySetOwner,
	applySetPanelOpen,
	applySetProgress,
	applySetRestartWatch,
	applySetSaveState,
	applySetSummary,
	applyStageConfigFields,
	applyStageConfigReplace,
	applyUpdateItem,
	createInitialState,
	selectBlockedCount,
	selectDangerCount,
	selectFailedCount,
	selectHasStagedConfigFields,
	selectHasStagedConfigReplace,
	selectPendingCount,
	shouldWarnBeforeUnload
} from './queue-core';
import type {
	ActionOp,
	GlobalNotice,
	LocateTarget,
	PendingItem,
	PendingState,
	RestartWatch,
	SaveRunSummary,
	SaveState,
	StageConfigFieldsInput,
	StageConfigReplaceInput
} from './types';

export const pendingState = $state<PendingState>(createInitialState());

let idSequence = 0;

function nextId(): string {
	idSequence += 1;
	return `pending-${Date.now().toString(36)}-${idSequence.toString(36)}`;
}

function meta(): { now: number; id: string } {
	return { now: Date.now(), id: nextId() };
}

export function stageConfigFields(
	group: 'config' | 'ntp',
	input: StageConfigFieldsInput
): void {
	applyStageConfigFields(pendingState, group, input, meta());
}

export function hasStagedConfigReplace(): boolean {
	return selectHasStagedConfigReplace(pendingState);
}

export function hasStagedConfigFields(): boolean {
	return selectHasStagedConfigFields(pendingState);
}

export function removeConfigReplace(): void {
	const ids = pendingState.items
		.filter((item) => item.key === 'settings:config' && item.op === 'settings.replace')
		.map((item) => item.id);
	if (ids.length > 0) removeItems(ids);
}

export function clearConfigFieldGroup(group: 'config' | 'ntp'): void {
	stageConfigFields(group, { patch: {}, dirtyFields: [], base: {}, validation: [] });
}

export function stageConfigReplace(input: StageConfigReplaceInput): void {
	applyStageConfigReplace(pendingState, input, meta());
}

export function enqueueAction(
	op: ActionOp,
	payload?: Record<string, unknown>,
	opts?: { summary?: string; detail?: string; target?: LocateTarget }
): string {
	return applyEnqueueAction(pendingState, op, payload, opts, meta());
}

export function removeItem(id: string): void {
	applyRemoveItem(pendingState, id);
}

export function clearAll(): void {
	applyClearAll(pendingState);
}

export function removeFailedItems(): void {
	applyRemoveFailedItems(pendingState);
}

export function resetFailedForRetry(): void {
	applyResetFailedForRetry(pendingState);
}

export function updateItem(id: string, patch: Partial<PendingItem>): void {
	applyUpdateItem(pendingState, id, patch);
}

export function removeItems(ids: string[]): void {
	applyRemoveItems(pendingState, ids);
}

export function setSaveState(state: SaveState): void {
	applySetSaveState(pendingState, state);
}

export function setProgress(
	patch: Partial<
		Pick<
			PendingState,
			'stage' | 'stageLabel' | 'currentItemId' | 'currentLabel' | 'restartOutageNote' | 'operation'
		>
	>
): void {
	applySetProgress(pendingState, patch);
}

export function setSummary(summary: SaveRunSummary | null): void {
	applySetSummary(pendingState, summary);
}

export function setGlobalNotice(notice: GlobalNotice | null): void {
	applySetGlobalNotice(pendingState, notice);
}

export function setRestartWatch(watch: RestartWatch | null): void {
	applySetRestartWatch(pendingState, watch);
}

export function setPanelOpen(open: boolean): void {
	applySetPanelOpen(pendingState, open);
}

export function togglePanel(): void {
	applySetPanelOpen(pendingState, !pendingState.panelOpen);
}

export function requestLocate(target: LocateTarget): void {
	applyRequestLocate(pendingState, target);
}

export function clearLocate(): void {
	applyClearLocate(pendingState);
}

export function bumpRevision(domain: string): void {
	applyBumpRevision(pendingState, domain);
}

export function pendingCount(): number {
	return selectPendingCount(pendingState);
}

export function failedCount(): number {
	return selectFailedCount(pendingState);
}

export function blockedCount(): number {
	return selectBlockedCount(pendingState);
}

export function dangerCount(): number {
	return selectDangerCount(pendingState);
}

export function setOwner(owner: string | null): void {
	applySetOwner(pendingState, owner);
}

export function resetForLogout(): void {
	applyResetForLogout(pendingState);
}

let unloadHandler: ((event: BeforeUnloadEvent) => void) | null = null;

export function startPendingRuntime(): () => void {
	if (typeof window === 'undefined') return () => {};
	if (!unloadHandler) {
		unloadHandler = (event: BeforeUnloadEvent) => {
			if (shouldWarnBeforeUnload(pendingState)) {
				event.preventDefault();
				event.returnValue = '';
			}
		};
		window.addEventListener('beforeunload', unloadHandler);
	}
	const handler = unloadHandler;
	let stopped = false;
	return () => {
		if (stopped) return;
		stopped = true;
		if (unloadHandler === handler) {
			window.removeEventListener('beforeunload', handler);
			unloadHandler = null;
		}
	};
}
