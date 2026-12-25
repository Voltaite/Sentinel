export type NavHref =
	| '/alerts'
	| '/dashboard'
	| '/flows'
	| '/events'
	| '/rules'
	| '/assets'
	| '/tracking'
	| '/sensor'
	| '/settings';

export interface NavItem {
	href: NavHref;
	label: string;
	description: string;
	pending?: boolean;
}

export const navItems: NavItem[] = [
	{ href: '/dashboard', label: '总览', description: '态势总览与统计' },
	{ href: '/alerts', label: '告警处置', description: '实时告警队列' },
	{ href: '/flows', label: '流量', description: '流记录检索' },
	{ href: '/events', label: '事件', description: 'DNS/TLS/HTTP 事件' },
	{ href: '/rules', label: '规则', description: '规则集与更新' },
	{ href: '/assets', label: '资产', description: '资产与分组' },
	{ href: '/tracking', label: '追踪', description: '追踪清单：关注目标与命中' },
	{ href: '/sensor', label: '传感器', description: '管线与传感器状态' },
	{ href: '/settings', label: '设置', description: '配置、审计与令牌' }
];

export function isNavActive(pathname: string, href: NavHref): boolean {
	return pathname === href || pathname.startsWith(`${href}/`);
}
