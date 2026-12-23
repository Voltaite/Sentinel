import type {
	GlobalNotice,
	ItemStatus,
	RestartWatch,
	SaveOutcome
} from '$lib/pending/types';

export const DOMAIN_ORDER = ['settings', 'service', 'ntp', 'rules', 'syslog'] as const;

const DOMAIN_LABELS: Record<string, string> = {
	settings: '配置',
	service: '服务控制',
	ntp: '时间同步',
	rules: '检测规则',
	syslog: '系统日志'
};

export function domainLabel(domain: string): string {
	return DOMAIN_LABELS[domain] ?? '其他';
}

export function itemStatusLabel(status: ItemStatus): string {
	switch (status) {
		case 'staged':
			return '待保存';
		case 'running':
			return '执行中';
		case 'succeeded':
			return '已完成';
		case 'failed':
			return '失败';
		case 'blocked':
			return '依赖失败未执行';
	}
}

export function itemStatusClass(status: ItemStatus): string {
	switch (status) {
		case 'failed':
			return 'border-danger bg-danger-bg text-danger';
		case 'blocked':
			return 'border-warn bg-warn-bg text-warn';
		case 'running':
			return 'border-primary bg-primary-tint text-primary';
		case 'succeeded':
			return 'border-ok bg-ok-bg text-ok';
		default:
			return 'border-line-strong bg-sunken text-ink-2';
	}
}

export function outcomeStatusLabel(status: SaveOutcome['status']): string {
	switch (status) {
		case 'succeeded':
			return '成功';
		case 'failed':
			return '失败';
		case 'blocked':
			return '阻塞';
	}
}

export function outcomeStatusClass(status: SaveOutcome['status']): string {
	switch (status) {
		case 'succeeded':
			return 'border-ok bg-ok-bg text-ok';
		case 'failed':
			return 'border-danger bg-danger-bg text-danger';
		case 'blocked':
			return 'border-warn bg-warn-bg text-warn';
	}
}

export function operationStatusLabel(status: string): string {
	switch (status) {
		case 'running':
			return '进行中';
		case 'succeeded':
			return '已完成';
		case 'failed':
			return '失败';
		case 'lost':
			return '状态未知';
		default:
			return '处理中';
	}
}

export function restartStatusLabel(status: RestartWatch['status']): string {
	switch (status) {
		case 'waiting':
			return '等待服务恢复';
		case 'timed_out':
			return '等待超时';
		case 'recovered':
			return '服务已恢复';
		case 'paused':
			return '已暂停，等待恢复';
		case 'failed':
			return '重启检查失败';
	}
}

export function formatElapsed(ms: number): string {
	if (!Number.isFinite(ms) || ms < 0) return '—';
	const seconds = Math.round(ms / 1000);
	if (seconds < 1) return '不足 1 秒';
	return `${seconds} 秒`;
}

export function noticeHint(kind: GlobalNotice['kind'], message: string): string {
	switch (kind) {
		case 'auth':
			return message.includes('重新登录') ? '' : '请重新登录后继续保存。';
		case 'csrf':
			return message.includes('刷新页面') ? '' : '请刷新页面后重试。';
		case 'network':
			return message.includes('恢复网络') ? '' : '请恢复网络后继续保存。';
		case 'validation':
			return message.includes('校验') ? '' : '请修正后重试保存。';
		default:
			return '';
	}
}
