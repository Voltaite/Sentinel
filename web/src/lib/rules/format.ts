import { ApiError, describeApiError, type Me, type RulesStatus } from '../api/client';

export interface BadgeMeta {
	label: string;
	className: string;
}

const neutral: BadgeMeta = {
	label: '未知',
	className: 'border border-line bg-sunken text-ink-3'
};

/** `RuleSourceView.status` values from the backend. */
export function sourceStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '正常',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'not-modified':
			return { label: '未变更', className: 'border border-primary-line bg-primary-tint text-primary' };
		case 'cached':
			return {
				label: '缓存回退',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'needs_auth_key':
			return {
				label: '需要 Auth-Key',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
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
	if (name === 'ipsum') return 'Unlicense（公共领域）';
	if (
		name === 'abuse.ch/sslbl-cert' ||
		name === 'abuse.ch/feodotracker' ||
		name === 'abuse.ch/sslbl-ja3'
	) {
		return 'CC0-1.0';
	}
	if (name === 'abuse.ch/urlhaus' || name === 'abuse.ch/threatfox') {
		return 'abuse.ch Terms of Use（公平使用；商业使用可能需订阅）';
	}
	if (name.startsWith('abuse.ch/')) return 'abuse.ch Terms of Use';
	if (name === 'local') return '本地自定义规则';
	return '未标注';
}

/**
 * Short Chinese description for a known rule source, shown under the source
 * name in the settings and rules pages. Unknown or custom sources return
 * `null` so the UI renders nothing instead of guessing.
 */
export function sourceDescription(name: string): string | null {
	switch (name) {
		case 'et/open':
			return 'Emerging Threats 开源 Suricata 规则集（通用威胁与攻击规则）';
		case 'abuse.ch/sslbl-cert':
			return 'abuse.ch SSLBL 恶意 TLS 证书黑名单（按证书指纹拦截）';
		case 'abuse.ch/threatfox':
			return 'abuse.ch ThreatFox 恶意软件 IOC 库（IP / 域名 / URL 等威胁指标）';
		case 'abuse.ch/urlhaus':
			return 'abuse.ch URLhaus 恶意 URL 规则（HTTP 精确 URL 匹配）';
		case 'ipsum':
			return 'IPsum 多黑名单汇总的恶意 / 扫描器 IP 列表（ip-list 转换）';
		case 'local':
			return '本地自定义规则（部署方自行维护）';
		case 'abuse.ch/feodotracker':
			return 'abuse.ch Feodo Tracker 僵尸网络 C2 黑名单（历史兼容源）';
		case 'abuse.ch/sslbl-ja3':
			return 'abuse.ch SSLBL JA3 恶意 TLS 指纹黑名单（历史兼容源）';
		default:
			return null;
	}
}

/** Human label for `RuleSourceView.format` / `SettingsRuleSource.format`. */
export function sourceFormatLabel(format: string): string {
	switch (format) {
		case 'rules':
			return 'Suricata 规则';
		case 'tar.gz':
			return '规则归档 (tar.gz)';
		case 'feodo-csv':
			return 'Feodo CSV';
		case 'ip-list':
			return 'IP/CIDR 列表';
		default:
			return format || '未知';
	}
}

/** `RuleUpdateView.status` values from the backend. */
export function updateStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '成功',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'partial':
			return {
				label: '部分成功',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'error':
			return { label: '错误', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'rolled-back':
			return {
				label: '已回滚',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		default:
			return { label: status || '未知', className: neutral.className };
	}
}

/** `RuleTaskView.state` values from the backend. */
export function taskStateMeta(state: string): BadgeMeta {
	switch (state) {
		case 'running':
			return { label: '进行中', className: 'border border-primary-line bg-primary-tint text-primary' };
		case 'success':
			return {
				label: '成功',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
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
