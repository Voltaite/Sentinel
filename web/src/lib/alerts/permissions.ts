import type { Me } from '../api/client';

/**
 * Alert triage writes require the backend role `admin` or `analyst`. The
 * effective role already applies token scope (a `read` token on an admin
 * account is capped to `viewer`), so use `effective_role`, never `role`.
 */
export function canWriteAlerts(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	if (!user) return false;
	return user.effective_role === 'admin' || user.effective_role === 'analyst';
}

export function isReadOnlyUser(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	return !canWriteAlerts(user);
}

export function readOnlyReason(user: Pick<Me, 'effective_role'> | null | undefined): string {
	if (!user) return '未登录或会话不可用，无法执行处置操作。';
	if (user.effective_role === 'viewer') {
		return '当前账号为只读（viewer），可查看告警与下载 PCAP，但不能确认、关闭、备注或创建抑制规则。';
	}
	return '当前账号权限不足，无法执行处置操作。';
}
