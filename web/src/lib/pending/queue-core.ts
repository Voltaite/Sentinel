import type {
	ActionOp,
	LocateTarget,
	PendingItem,
	PendingState,
	SaveOutcome,
	SaveRunSummary,
	SaveState,
	StageConfigFieldsInput,
	StageConfigReplaceInput,
	ValidationIssue
} from './types';

export interface QueueMeta {
	now: number;
	id: string;
}

export const CONFIG_KEY = 'settings:config';
export const CONFIG_PATCH_OP = 'settings.patch';
export const CONFIG_REPLACE_OP = 'settings.replace';

export interface ActionCatalogEntry {
	op: ActionOp;
	key: string;
	domain: string;
	summary: string;
	danger: boolean;
	dangerLabel?: string;
	target: LocateTarget;
	dependsOn: string[];
}

export const ACTION_CATALOG: Record<ActionOp, ActionCatalogEntry> = {
	'service.restart': {
		op: 'service.restart',
		key: 'service:restart',
		domain: 'service',
		summary: '重启服务',
		danger: true,
		dangerLabel: '服务将短暂中断，期间界面可能无法访问',
		target: { tab: 'service' },
		dependsOn: [CONFIG_KEY]
	},
	'rules.reload': {
		op: 'rules.reload',
		key: 'rules:reload',
		domain: 'rules',
		summary: '重载检测规则',
		danger: true,
		dangerLabel: '重载期间检测可能短暂中断',
		target: { tab: 'rules' },
		dependsOn: [CONFIG_KEY, 'service:restart']
	},
	'ntp.push': {
		op: 'ntp.push',
		key: 'ntp:push',
		domain: 'ntp',
		summary: '下发生效时间同步配置到主机',
		danger: true,
		dangerLabel: '将修改主机时间同步配置',
		target: { tab: 'ntp' },
		dependsOn: [CONFIG_KEY, 'service:restart']
	},
	'ntp.resync': {
		op: 'ntp.resync',
		key: 'ntp:resync',
		domain: 'ntp',
		summary: '重新同步主机时间',
		danger: true,
		dangerLabel: '将立即调整主机时间',
		target: { tab: 'ntp' },
		dependsOn: [CONFIG_KEY, 'service:restart']
	},
	'syslog.test': {
		op: 'syslog.test',
		key: 'syslog:test',
		domain: 'syslog',
		summary: '发送系统日志测试消息',
		danger: false,
		target: { tab: 'syslog' },
		dependsOn: ['service:restart']
	}
};

export function createInitialState(): PendingState {
	return {
		items: [],
		saveState: 'idle',
		stage: 'validate',
		stageLabel: '',
		currentItemId: null,
		currentLabel: null,
		restartOutageNote: null,
		operation: null,
		summary: null,
		globalNotice: null,
		restartWatch: null,
		panelOpen: false,
		locateRequest: null,
		locateSeq: 0,
		configResetNonce: 0,
		resetEpoch: 0,
		restartCheckInFlight: false,
		dataRevision: {},
		owner: null,
		lastCompletedAt: null
	};
}

export function isBusySaveState(state: SaveState): boolean {
	return state === 'saving' || state === 'applying' || state === 'restarting';
}

function assertNotBusy(state: PendingState): void {
	if (isBusySaveState(state.saveState)) throw new Error('save_in_progress');
}

function uniqueStrings(values: string[]): string[] {
	const out: string[] = [];
	const seen = new Set<string>();
	for (const value of values) {
		if (seen.has(value)) continue;
		seen.add(value);
		out.push(value);
	}
	return out;
}

function asRecord(value: unknown): Record<string, unknown> {
	return { ...(value as Record<string, unknown>) };
}

/** Move the save state to `staged` when something is queued and we are idle/finished. */
function normalizeStaged(state: PendingState): void {
	if (isBusySaveState(state.saveState)) return;
	const hasStaged = state.items.some((item) => item.status === 'staged');
	if (hasStaged) {
		if (
			state.saveState === 'idle' ||
			state.saveState === 'success' ||
			state.saveState === 'partial-failure' ||
			state.saveState === 'error' ||
			state.saveState === 'staged'
		) {
			state.saveState = 'staged';
		}
		return;
	}
	if (state.saveState === 'staged') state.saveState = 'idle';
}

export function applyStageConfigFields(
	state: PendingState,
	group: string,
	input: StageConfigFieldsInput,
	meta: QueueMeta
): void {
	assertNotBusy(state);
	if (selectHasStagedConfigReplace(state)) throw new Error('config_replace_staged');

	const existing = state.items.find(
		(item) => item.key === CONFIG_KEY && item.op === CONFIG_PATCH_OP
	);
	const contributions: NonNullable<PendingItem['contributions']> = {
		...(existing?.contributions ?? {})
	};

	const dirtyFields = input.dirtyFields ?? [];
	if (dirtyFields.length === 0) {
		delete contributions[group];
	} else {
		contributions[group] = {
			patch: asRecord(input.patch),
			dirtyFields: uniqueStrings(dirtyFields),
			base: { ...input.base },
			validation: [...(input.validation ?? [])],
			target: input.target ? { ...input.target } : undefined
		};
	}

	const groups = Object.keys(contributions);
	if (groups.length === 0) {
		if (existing) state.items = state.items.filter((item) => item.id !== existing.id);
		normalizeStaged(state);
		return;
	}

	const mergedPatch: Record<string, unknown> = {};
	const mergedBase: Record<string, unknown> = {};
	const mergedDirty: string[] = [];
	const mergedValidation: ValidationIssue[] = [];
	let mergedTarget: LocateTarget | undefined;

	for (const name of groups) {
		const contribution = contributions[name];
		Object.assign(mergedPatch, contribution.patch);
		Object.assign(mergedBase, contribution.base);
		mergedDirty.push(...contribution.dirtyFields);
		mergedValidation.push(...contribution.validation);
		if (!mergedTarget && contribution.target) mergedTarget = { ...contribution.target };
	}

	const fields = uniqueStrings(mergedDirty);
	const summary = `保存设置更改（${fields.length} 项）`;

	if (existing) {
		existing.contributions = contributions;
		existing.payload = { patch: mergedPatch };
		existing.base = mergedBase;
		existing.fields = fields;
		existing.validation = mergedValidation;
		existing.target = mergedTarget ?? existing.target ?? { tab: 'settings' };
		existing.summary = summary;
		existing.status = 'staged';
		existing.error = null;
		existing.updatedAt = meta.now;
	} else {
		state.items.push({
			id: meta.id,
			domain: 'settings',
			op: CONFIG_PATCH_OP,
			key: CONFIG_KEY,
			summary,
			payload: { patch: mergedPatch },
			base: mergedBase,
			fields,
			danger: false,
			target: mergedTarget ?? { tab: 'settings' },
			validation: mergedValidation,
			status: 'staged',
			error: null,
			attempts: 0,
			createdAt: meta.now,
			updatedAt: meta.now,
			contributions
		});
	}
	normalizeStaged(state);
}

function defaultReplaceSummary(input: StageConfigReplaceInput): string {
	if (input.kind === 'import') return '导入配置并应用（整份替换）';
	if (input.kind === 'rollback') {
		return input.version !== undefined
			? `回滚配置到版本 ${input.version}`
			: '回滚配置到上一版本';
	}
	return '重新生成配置文件并修复漂移';
}

function defaultReplaceDetail(input: StageConfigReplaceInput): string {
	if (input.kind === 'import') {
		const count = input.importRequest?.secrets
			? Object.keys(input.importRequest.secrets).length
			: 0;
		return count > 0
			? `整份替换当前配置，导入内容包含 ${count} 项密钥（仅保存在内存中）`
			: '整份替换当前配置';
	}
	if (input.kind === 'rollback') {
		return input.version !== undefined
			? `将当前配置恢复到版本 ${input.version}`
			: '将当前配置恢复到上一版本';
	}
	return '重新生成配置文件并修复漂移';
}

export function applyStageConfigReplace(
	state: PendingState,
	input: StageConfigReplaceInput,
	meta: QueueMeta
): void {
	assertNotBusy(state);
	const hadConfigItem = state.items.some((item) => item.key === CONFIG_KEY);
	if (hadConfigItem) state.configResetNonce += 1;
	state.items = state.items.filter((item) => item.key !== CONFIG_KEY);

	const payload: Record<string, unknown> = { kind: input.kind };
	if (input.version !== undefined) payload.version = input.version;
	if (input.importRequest !== undefined) payload.importRequest = input.importRequest;

	state.items.push({
		id: meta.id,
		domain: 'settings',
		op: CONFIG_REPLACE_OP,
		key: CONFIG_KEY,
		summary: defaultReplaceSummary(input),
		detail: input.detail ?? defaultReplaceDetail(input),
		payload,
		danger: true,
		dangerLabel: '整份替换当前配置',
		target: input.target ? { ...input.target } : { tab: 'settings' },
		validation: [],
		status: 'staged',
		error: null,
		attempts: 0,
		createdAt: meta.now,
		updatedAt: meta.now,
		contributions: {}
	});
	normalizeStaged(state);
}

export function applyEnqueueAction(
	state: PendingState,
	op: ActionOp,
	payload?: Record<string, unknown>,
	opts?: { summary?: string; detail?: string; target?: LocateTarget },
	meta?: QueueMeta
): string {
	assertNotBusy(state);
	const entry = ACTION_CATALOG[op];
	if (!entry) throw new Error(`unknown_action:${op}`);
	const stamp = meta?.now ?? Date.now();

	const existing = state.items.find((item) => item.key === entry.key);
	if (existing) {
		if (payload !== undefined) existing.payload = { ...payload };
		if (opts?.summary !== undefined) existing.summary = opts.summary;
		else existing.summary = entry.summary;
		if (opts?.detail !== undefined) existing.detail = opts.detail;
		if (opts?.target !== undefined) existing.target = { ...opts.target };
		if (existing.status !== 'running') {
			existing.status = 'staged';
			existing.error = null;
		}
		existing.updatedAt = stamp;
		normalizeStaged(state);
		return existing.id;
	}

	const id = meta?.id ?? `${entry.key}:${stamp}`;
	state.items.push({
		id,
		domain: entry.domain,
		op: entry.op,
		key: entry.key,
		summary: opts?.summary ?? entry.summary,
		detail: opts?.detail,
		payload: payload ? { ...payload } : {},
		danger: entry.danger,
		dangerLabel: entry.dangerLabel,
		target: opts?.target ? { ...opts.target } : { ...entry.target },
		dependsOn: [...entry.dependsOn],
		validation: [],
		status: 'staged',
		error: null,
		attempts: 0,
		createdAt: stamp,
		updatedAt: stamp
	});
	normalizeStaged(state);
	return id;
}

function clearEmptyDisplay(state: PendingState): void {
	state.saveState = 'idle';
	state.stage = 'validate';
	state.stageLabel = '';
	state.currentItemId = null;
	state.currentLabel = null;
	state.restartOutageNote = null;
	state.operation = null;
	state.globalNotice = null;
	state.restartWatch = null;
}

function removedConfigItem(removed: PendingItem[]): boolean {
	return removed.some(
		(item) => item.key === CONFIG_KEY && item.status !== 'succeeded'
	);
}

/**
 * Reset all session-scoped queue state for an explicit sign-out. Data
 * revisions and the monotonic locate sequence are kept.
 */
export function applyResetForLogout(state: PendingState): void {
	const hadConfig = state.items.some((item) => item.key === CONFIG_KEY);
	state.items = [];
	state.saveState = 'idle';
	state.stage = 'validate';
	state.stageLabel = '';
	state.currentItemId = null;
	state.currentLabel = null;
	state.restartOutageNote = null;
	state.operation = null;
	state.summary = null;
	state.globalNotice = null;
	state.restartWatch = null;
	state.panelOpen = false;
	state.locateRequest = null;
	state.owner = null;
	state.lastCompletedAt = null;
	state.resetEpoch += 1;
	state.restartCheckInFlight = false;
	if (hadConfig) state.configResetNonce += 1;
}

/**
 * Remember the signed-in owner. Same-owner calls are a no-op; the first owner
 * on an unowned state only records the owner; changing owners (or clearing a
 * non-null owner) resets all session-scoped state first.
 */
export function applySetOwner(state: PendingState, owner: string | null): void {
	if (owner === state.owner) return;
	if (state.owner === null) {
		state.owner = owner;
		return;
	}
	if (owner === null) {
		applyResetForLogout(state);
		return;
	}
	applyResetForLogout(state);
	state.owner = owner;
}

export function applyRemoveItem(state: PendingState, id: string): void {
	const removed = state.items.find((item) => item.id === id);
	const oldSaveState = state.saveState;
	state.items = state.items.filter((item) => item.id !== id);
	if (removed && removed.status !== 'succeeded') {
		state.resetEpoch += 1;
		state.restartCheckInFlight = false;
	}
	if (removed && removedConfigItem([removed])) state.configResetNonce += 1;
	if (isBusySaveState(state.saveState)) return;
	if (state.items.length === 0) {
		const userRemoval = removed !== undefined && removed.status !== 'succeeded';
		clearEmptyDisplay(state);
		if (
			userRemoval &&
			(oldSaveState === 'partial-failure' || oldSaveState === 'error')
		) {
			state.summary = null;
		}
		return;
	}
	normalizeStaged(state);
}

export function applyRemoveItems(state: PendingState, ids: string[]): void {
	const remove = new Set(ids);
	const removed = state.items.filter((item) => remove.has(item.id));
	const oldSaveState = state.saveState;
	state.items = state.items.filter((item) => !remove.has(item.id));
	if (removed.some((item) => item.status !== 'succeeded')) {
		state.resetEpoch += 1;
		state.restartCheckInFlight = false;
	}
	if (removedConfigItem(removed)) state.configResetNonce += 1;
	if (isBusySaveState(state.saveState)) return;
	if (state.items.length === 0) {
		const userRemoval = removed.some((item) => item.status !== 'succeeded');
		clearEmptyDisplay(state);
		if (
			userRemoval &&
			(oldSaveState === 'partial-failure' || oldSaveState === 'error')
		) {
			state.summary = null;
		}
		return;
	}
	normalizeStaged(state);
}

export function applyClearAll(state: PendingState): void {
	if (isBusySaveState(state.saveState)) return;
	state.items = [];
	state.configResetNonce += 1;
	state.resetEpoch += 1;
	state.restartCheckInFlight = false;
	clearEmptyDisplay(state);
	state.summary = null;
	state.lastCompletedAt = null;
}

export function applyRemoveFailedItems(state: PendingState): void {
	const removeIds = new Set(
		state.items
			.filter((item) => item.status === 'failed' || item.status === 'blocked')
			.map((item) => item.id)
	);
	const removed = state.items.filter((item) => removeIds.has(item.id));
	state.items = state.items.filter((item) => !removeIds.has(item.id));
	if (removed.length > 0) {
		state.resetEpoch += 1;
		state.restartCheckInFlight = false;
	}
	if (removed.some((item) => item.key === CONFIG_KEY)) state.configResetNonce += 1;
	if (isBusySaveState(state.saveState)) return;
	if (state.items.length === 0) {
		clearEmptyDisplay(state);
		state.summary = null;
		return;
	}
	if (state.items.some((item) => item.status === 'staged')) {
		state.saveState = 'staged';
	} else if (state.saveState === 'partial-failure' || state.saveState === 'error') {
		state.saveState = 'idle';
	}
}

export function applyResetFailedForRetry(state: PendingState): void {
	for (const item of state.items) {
		if (item.status === 'failed' || item.status === 'blocked') {
			item.status = 'staged';
			item.error = null;
		}
	}
	normalizeStaged(state);
}

export function applyUpdateItem(
	state: PendingState,
	id: string,
	patch: Partial<PendingItem>
): void {
	const item = state.items.find((entry) => entry.id === id);
	if (!item) return;
	Object.assign(item, patch);
}

export function applySetSaveState(state: PendingState, next: SaveState): void {
	state.saveState = next;
}

export function applySetProgress(
	state: PendingState,
	patch: Partial<
		Pick<
			PendingState,
			'stage' | 'stageLabel' | 'currentItemId' | 'currentLabel' | 'restartOutageNote' | 'operation'
		>
	>
): void {
	Object.assign(state, patch);
}

export function applySetSummary(state: PendingState, summary: SaveRunSummary | null): void {
	state.summary = summary;
}

export function applySetGlobalNotice(
	state: PendingState,
	notice: PendingState['globalNotice']
): void {
	state.globalNotice = notice;
}

export function applySetRestartWatch(
	state: PendingState,
	watch: PendingState['restartWatch']
): void {
	state.restartWatch = watch;
}

export function applySetPanelOpen(state: PendingState, open: boolean): void {
	state.panelOpen = open;
}

export function applyRequestLocate(
	state: PendingState,
	target: LocateTarget,
	_now?: number
): void {
	void _now;
	state.locateSeq += 1;
	state.locateRequest = { target: { ...target }, nonce: state.locateSeq };
}

export function applyClearLocate(state: PendingState): void {
	state.locateRequest = null;
}

export function applyBumpRevision(state: PendingState, domain: string): void {
	state.dataRevision[domain] = (state.dataRevision[domain] ?? 0) + 1;
}

export function selectPendingCount(state: Pick<PendingState, 'items'>): number {
	return state.items.length;
}

export function selectFailedCount(state: Pick<PendingState, 'items'>): number {
	return state.items.filter((item) => item.status === 'failed').length;
}

export function selectBlockedCount(state: Pick<PendingState, 'items'>): number {
	return state.items.filter((item) => item.status === 'blocked').length;
}

export function selectDangerCount(state: Pick<PendingState, 'items'>): number {
	return state.items.filter((item) => item.danger).length;
}

export function selectHasStagedConfigReplace(state: Pick<PendingState, 'items'>): boolean {
	return state.items.some(
		(item) => item.key === CONFIG_KEY && item.op === CONFIG_REPLACE_OP
	);
}

export function selectHasStagedConfigFields(state: Pick<PendingState, 'items'>): boolean {
	return state.items.some((item) => item.key === CONFIG_KEY && item.op === CONFIG_PATCH_OP);
}

export function shouldWarnBeforeUnload(
	state: Pick<PendingState, 'items' | 'saveState'>
): boolean {
	if (state.items.length > 0) return true;
	return isBusySaveState(state.saveState);
}

export function outcomesFromItems(items: PendingItem[]): SaveOutcome[] {
	return items.map((item) => ({
		key: item.key,
		summary: item.summary,
		status:
			item.status === 'succeeded'
				? 'succeeded'
				: item.status === 'blocked'
					? 'blocked'
					: 'failed',
		message: item.error?.message,
		detail: item.error?.detail
	}));
}
