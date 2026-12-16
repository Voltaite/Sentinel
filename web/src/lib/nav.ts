export type NavHref = '/alerts' | '/dashboard' | '/rules' | '/assets' | '/sensor' | '/settings';

export interface NavItem {
	href: NavHref;
	label: string;
	description: string;
	pending?: boolean;
}

export const navItems: NavItem[] = [
	{ href: '/alerts', label: '告警 Triage', description: '实时告警队列' },
	{ href: '/dashboard', label: '驾驶舱', description: '统计视图', pending: true },
	{ href: '/rules', label: '规则', description: '规则集与更新', pending: true },
	{ href: '/assets', label: '资产', description: '资产与分组', pending: true },
	{ href: '/sensor', label: '传感器', description: '管线与传感器状态', pending: true },
	{ href: '/settings', label: '设置', description: '系统与认证设置', pending: true }
];
