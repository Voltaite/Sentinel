import type {
	SettingsApplyResult,
	SettingsImportRequest,
	SettingsPatch
} from '../api/client';

export type SaveState =
	| 'idle'
	| 'staged'
	| 'saving'
	| 'applying'
	| 'restarting'
	| 'success'
	| 'partial-failure'
	| 'error';

export type SaveStage =
	| 'validate'
	| 'business'
	| 'config'
	| 'restart'
	| 'post-config'
	| 'rule-tasks'
	| 'credentials'
	| 'done';

export type ItemStatus = 'staged' | 'running' | 'succeeded' | 'failed' | 'blocked';

export type ActionOp =
	| 'service.restart'
	| 'rules.reload'
	| 'ntp.push'
	| 'ntp.resync'
	| 'syslog.test';

export interface LocateTarget {
	tab?: string;
	field?: string;
	anchor?: string;
}

export interface ValidationIssue {
	message: string;
	field?: string;
	target?: LocateTarget;
}

export interface ItemError {
	message: string;
	detail?: string;
	field?: string;
	code?: string;
	retryable?: boolean;
	stage?: SaveStage;
}

export interface PendingItem {
	id: string;
	domain: string;
	op: string;
	key: string;
	summary: string;
	detail?: string;
	/** In-memory request data (patch/importRequest/...). Never rendered; secrets stay here only. */
	payload: Record<string, unknown>;
	base?: Record<string, unknown>;
	fields?: string[];
	/** Keys of items this item depends on (keys, not ids), e.g. `settings:config`. */
	dependsOn?: string[];
	danger: boolean;
	dangerLabel?: string;
	target?: LocateTarget;
	validation?: ValidationIssue[];
	status: ItemStatus;
	error?: ItemError | null;
	attempts: number;
	createdAt: number;
	updatedAt: number;
	operation?: {
		id: string | null;
		kind: 'restart' | 'reload';
		status: string;
		text: string;
	} | null;
	/** Per-group contributions used to rebuild the merged config patch. In memory only. */
	contributions?: Record<
		string,
		{
			patch: Record<string, unknown>;
			dirtyFields: string[];
			base: Record<string, unknown>;
			validation: ValidationIssue[];
			target?: LocateTarget;
		}
	>;
}

export interface SaveOutcome {
	key: string;
	summary: string;
	status: 'succeeded' | 'failed' | 'blocked';
	message?: string;
	detail?: string;
}

export interface SaveRunSummary {
	succeeded: number;
	failed: number;
	blocked: number;
	at: number;
	outcomes: SaveOutcome[];
	/** Sanitized apply/import/rollback result from the config stage, when one ran. */
	applyResult?: SettingsApplyResult | null;
}

export interface RestartWatch {
	status: 'waiting' | 'timed_out' | 'recovered' | 'failed' | 'paused';
	accepted: boolean;
	operationId: string | null;
	previousUptimeSeconds: number | null;
	startedAt: number;
	elapsedMs: number;
	healthText: string;
	operationText: string;
	expectation: string;
}

export interface GlobalNotice {
	kind: 'auth' | 'csrf' | 'network' | 'validation' | 'info';
	message: string;
	detail?: string;
}

export interface PendingState {
	items: PendingItem[];
	saveState: SaveState;
	stage: SaveStage;
	stageLabel: string;
	currentItemId: string | null;
	currentLabel: string | null;
	restartOutageNote: string | null;
	operation: { id: string | null; kind: 'restart' | 'reload'; status: string; text: string } | null;
	summary: SaveRunSummary | null;
	globalNotice: GlobalNotice | null;
	restartWatch: RestartWatch | null;
	panelOpen: boolean;
	locateRequest: { target: LocateTarget; nonce: number } | null;
	/** Monotonic internal counter used for locate request nonces. */
	locateSeq: number;
	/** Bumped whenever staged config input is cleared/replaced outside a successful save. */
	configResetNonce: number;
	/** Bumped when session-scoped state is reset or items are actively removed. */
	resetEpoch: number;
	/** True while a continue-wait or restart health check is in flight. */
	restartCheckInFlight: boolean;
	dataRevision: Record<string, number>;
	owner: string | null;
	lastCompletedAt: number | null;
}

export interface StageConfigFieldsInput {
	patch: SettingsPatch;
	dirtyFields: string[];
	base: Record<string, unknown>;
	validation?: ValidationIssue[];
	target?: LocateTarget;
}

export interface StageConfigReplaceInput {
	kind: 'import' | 'rollback' | 'regenerate';
	version?: number;
	importRequest?: SettingsImportRequest;
	detail?: string;
	target?: LocateTarget;
}
