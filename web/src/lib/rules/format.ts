import { ApiError, describeApiError, type Me, type RulesStatus } from '../api/client';

export interface BadgeMeta {
	label: string;
	className: string;
}

const neutral: BadgeMeta = {
	label: '未知',
	className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
};

/** `RuleSourceView.status` values from the backend. */
export function sourceStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '正常',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'not-modified':
			return { label: '未变更', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		case 'cached':
			return {
				label: '缓存回退',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		case 'failed':
			return { label: '失败', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		case 'disabled':
			return { label: '已禁用', className: neutral.className };
		case 'unknown':
			return { label: '未知', className: neutral.className };
		default:
			return { label: status || '未知', className: neutral.className };
	}
}

/**
 * License shown for a configured rule source (PLAN.md §9).
 *
 * Mirrors the backend's `rules::source::license_for` mapping so the rules page
 * can display the real terms without an API field. ET Open is mixed BSD/GPLv2
 * per rule file header; it must not be presented as a single license.
 */
export function sourceLicenseLabel(name: string): string {
	if (name === 'et/open') return 'ET Open：BSD/GPLv2 混合（按规则文件头部）';
	if (name === 'abuse.ch/feodotracker' || name === 'abuse.ch/sslbl-ja3') return 'CC0-1.0';
	if (name === 'abuse.ch/urlhaus') {
		return 'abuse.ch Terms of Use（公平使用；商业使用可能需订阅）';
	}
	if (name.startsWith('abuse.ch/')) return 'abuse.ch Terms of Use';
	if (name === 'local') return '本地自定义规则';
	return '未标注';
}

/** `RuleUpdateView.status` values from the backend. */
export function updateStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '成功',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'partial':
			return {
				label: '部分成功',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		case 'failed':
			return { label: '失败', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		case 'error':
			return { label: '错误', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		case 'rolled-back':
			return {
				label: '已回滚',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		default:
			return { label: status || '未知', className: neutral.className };
	}
}

/** `RuleTaskView.state` values from the backend. */
export function taskStateMeta(state: string): BadgeMeta {
	switch (state) {
		case 'running':
			return { label: '进行中', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		case 'success':
			return {
				label: '成功',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'failed':
			return { label: '失败', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		default:
			return { label: state || '未知', className: neutral.className };
	}
}

export function taskKindLabel(kind: string): string {
	switch (kind) {
		case 'update':
			return '规则更新';
		case 'check':
			return '规则检查';
		case 'rollback':
			return '规则回滚';
		default:
			return kind || '任务';
	}
}

/** Whether the page should keep polling `GET /api/v1/rules` for progress. */
export function shouldPollRules(status: RulesStatus | null | undefined): boolean {
	return status?.task?.state === 'running';
}

/**
 * Rule updates, checks and rollbacks are admin-only on the backend. The
 * effective role already applies token scope, so use `effective_role`.
 */
export function canManageRules(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	return user?.effective_role === 'admin';
}

export function rulesReadOnlyReason(
	user: Pick<Me, 'effective_role'> | null | undefined
): string {
	if (!user) return '未登录或会话不可用，无法执行规则更新与回滚。';
	if (user.effective_role === 'admin') return '';
	if (user.effective_role === 'viewer') {
		return '当前账号为只读（viewer），可查看规则集与源状态，仅管理员（admin）可执行规则更新、检查与回滚。';
	}
	return '当前账号为分析员（analyst），可查看规则集与源状态，仅管理员（admin）可执行规则更新、检查与回滚。';
}

/**
 * Shared refresh failure semantics: keep existing data and show an inline
 * error when data is already present, otherwise show the full error state.
 */
export function describeRefreshFailure(
	hadData: boolean,
	message: string
): { keepData: boolean; inlineError: string | null; fullError: string | null } {
	if (hadData) {
		return { keepData: true, inlineError: message, fullError: null };
	}
	return { keepData: false, inlineError: null, fullError: message };
}

/** Chinese message for a failed rule action; 409 is the common busy conflict. */
export function ruleActionErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 409) {
			const detail = error.detail.trim();
			return detail
				? `已有规则更新或回滚任务正在运行：${detail}`
				: '已有规则更新或回滚任务正在运行，请等待完成后再试。';
		}
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'forbidden') return '当前账号无权执行规则更新或回滚（仅管理员）。';
		}
	}
	return describeApiError(error);
}
