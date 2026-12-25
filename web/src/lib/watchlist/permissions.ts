/**
 * Watchlist writes require the backend role `admin` or `analyst`. The
 * effective role already applies token scope (a read-scope token on an admin
 * account is capped to `viewer`), so callers pass `effective_role`.
 */
export function canWriteWatchlist(role: string | null | undefined): boolean {
	return role === 'admin' || role === 'analyst';
}

export function isWatchlistReadOnly(role: string | null | undefined): boolean {
	return !canWriteWatchlist(role);
}

export function watchlistReadOnlyReason(role: string | null | undefined): string {
	if (!role) return '未登录或会话不可用，追踪清单仅可查看与导出。';
	if (canWriteWatchlist(role)) return '';
	if (role === 'viewer') {
		return '当前账号为只读，可查看、筛选与导出追踪清单，仅管理员或分析员可新增、编辑、启停、删除目标、管理分组与导入。';
	}
	return '当前账号权限不足，追踪清单仅可查看、筛选与导出。';
}
