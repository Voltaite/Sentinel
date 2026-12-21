import {
	ApiError,
	type Asset,
	type AssetInput,
	type AssetNetworkInput,
	type Me
} from '../api/client';

export const ASSET_TYPES = ['host', 'network', 'service', 'application', 'other'] as const;
export const CRITICALITIES = ['low', 'medium', 'high', 'critical'] as const;

export type AssetTypeValue = (typeof ASSET_TYPES)[number];
export type CriticalityValue = (typeof CRITICALITIES)[number];

export interface AssetFormValues {
	name: string;
	asset_type: string;
	criticality: string;
	group: string;
	owner: string;
	tags: string;
	description: string;
	/**
	 * Original tag array of the asset being edited. Preserved verbatim until
	 * the user actually edits the tag input, so tags containing commas or
	 * newlines are not split and lost on save.
	 */
	originalTags?: string[];
	tagsEdited?: boolean;
}

export const ASSET_FIELD_KEYS = [
	'name',
	'asset_type',
	'criticality',
	'group',
	'owner',
	'tags',
	'description',
	'cidr',
	'note'
] as const;

export type AssetFieldKey = (typeof ASSET_FIELD_KEYS)[number];
export type AssetFieldErrors = Partial<Record<AssetFieldKey, string>>;

export function emptyAssetForm(): AssetFormValues {
	return {
		name: '',
		asset_type: 'host',
		criticality: 'medium',
		group: '',
		owner: '',
		tags: '',
		description: ''
	};
}

export function assetToForm(asset: Asset): AssetFormValues {
	return {
		name: asset.name,
		asset_type: asset.asset_type,
		criticality: asset.criticality || 'medium',
		group: asset.group ?? '',
		owner: asset.owner ?? '',
		tags: asset.tags.join(', '),
		description: asset.description ?? '',
		originalTags: [...asset.tags],
		tagsEdited: false
	};
}

export function assetTypeLabel(value: string): string {
	switch (value) {
		case 'host':
			return '主机';
		case 'network':
			return '网络';
		case 'service':
			return '服务';
		case 'application':
			return '应用';
		case 'other':
			return '其他';
		default:
			return value || '未知';
	}
}

export interface BadgeMeta {
	label: string;
	className: string;
}

export function criticalityMeta(value: string): BadgeMeta {
	switch (value) {
		case 'critical':
			return {
				label: '关键',
				className: 'border border-sev1-line bg-sev1-bg text-sev1'
			};
		case 'high':
			return {
				label: '高',
				className: 'border border-sev2-line bg-sev2-bg text-sev2'
			};
		case 'medium':
			return {
				label: '中',
				className: 'border border-sev3-line bg-sev3-bg text-sev3'
			};
		case 'low':
			return {
				label: '低',
				className: 'border border-sev4-line bg-sev4-bg text-sev4'
			};
		default:
			return {
				label: value || '未知',
				className: 'border border-sev4-line bg-sev4-bg text-sev4'
			};
	}
}

/** Split the tag textarea into trimmed non-empty tags (comma or newline). */
export function parseTags(input: string): string[] {
	return input
		.split(/[,，\n]/)
		.map((tag) => tag.trim())
		.filter((tag) => tag.length > 0);
}

function isValidIpv4(address: string): boolean {
	const parts = address.split('.');
	if (parts.length !== 4) return false;
	return parts.every(
		(part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255
	);
}

function isHexGroup(group: string): boolean {
	return /^[0-9a-fA-F]{1,4}$/.test(group);
}

function isValidIpv6(address: string): boolean {
	if (!address.includes(':')) return false;
	let text = address.toLowerCase();
	if (text.includes('.')) {
		const lastColon = text.lastIndexOf(':');
		if (lastColon < 0) return false;
		const tail = text.slice(lastColon + 1);
		if (!isValidIpv4(tail)) return false;
		text = `${text.slice(0, lastColon + 1)}0:0`;
	}
	if (text.includes(':::')) return false;
	const doubleColonCount = text.split('::').length - 1;
	if (doubleColonCount > 1) return false;
	if (doubleColonCount === 1) {
		const [left, right] = text.split('::');
		if (left.startsWith(':') || left.endsWith(':')) return false;
		if (right.startsWith(':') || right.endsWith(':')) return false;
		const leftGroups = left ? left.split(':') : [];
		const rightGroups = right ? right.split(':') : [];
		const groups = [...leftGroups, ...rightGroups];
		if (groups.length >= 8) return false;
		return groups.every(isHexGroup);
	}
	const groups = text.split(':');
	return groups.length === 8 && groups.every(isHexGroup);
}

export type IpOrCidrResult = { ok: true; value: string } | { ok: false; error: string };

/**
 * Validate an IPv4/IPv6 address or CIDR using the same shape the backend's
 * `normalize_cidr` accepts: a bare address defaults to /32 or /128, and the
 * prefix length must stay in range for the address family.
 */
export function validateIpOrCidr(raw: string): IpOrCidrResult {
	const trimmed = raw.trim();
	if (!trimmed) return { ok: false, error: '请输入 IP 地址或 CIDR 网段' };
	const pieces = trimmed.split('/');
	if (pieces.length > 2) return { ok: false, error: 'CIDR 只能包含一个 /' };
	const address = pieces[0]!.trim();
	const prefixRaw = pieces[1]?.trim();
	if (!address) return { ok: false, error: 'IP 地址不能为空' };
	const isV6 = address.includes(':');
	const isValid = isV6 ? isValidIpv6(address) : isValidIpv4(address);
	if (!isValid) {
		return {
			ok: false,
			error: isV6 ? '不是有效的 IPv6 地址' : '不是有效的 IPv4 地址'
		};
	}
	if (prefixRaw !== undefined) {
		if (!/^\d{1,3}$/.test(prefixRaw)) {
			return {
				ok: false,
				error: isV6 ? 'IPv6 前缀必须是 0-128 的整数' : 'IPv4 前缀必须是 0-32 的整数'
			};
		}
		const prefix = Number(prefixRaw);
		const max = isV6 ? 128 : 32;
		if (prefix > max) {
			return {
				ok: false,
				error: isV6 ? 'IPv6 前缀必须是 0-128 的整数' : 'IPv4 前缀必须是 0-32 的整数'
			};
		}
	}
	return { ok: true, value: trimmed };
}

function optionalText(value: string): string | null {
	const trimmed = value.trim();
	return trimmed ? trimmed : null;
}

export interface AssetValidationResult {
	errors: AssetFieldErrors;
	input: AssetInput | null;
}

export function validateAssetForm(values: AssetFormValues): AssetValidationResult {
	const errors: AssetFieldErrors = {};
	const name = values.name.trim();
	if (!name) errors.name = '资产名称不能为空';
	if (!(ASSET_TYPES as readonly string[]).includes(values.asset_type)) {
		errors.asset_type = '请选择有效的资产类型';
	}
	if (!(CRITICALITIES as readonly string[]).includes(values.criticality)) {
		errors.criticality = '请选择有效的关键级别';
	}
	if (Object.keys(errors).length > 0) {
		return { errors, input: null };
	}
	const tags = values.tagsEdited
		? parseTags(values.tags)
		: values.originalTags !== undefined
			? [...values.originalTags]
			: parseTags(values.tags);
	return {
		errors,
		input: {
			name,
			asset_type: values.asset_type,
			criticality: values.criticality,
			group: optionalText(values.group),
			owner: optionalText(values.owner),
			tags,
			description: optionalText(values.description)
		}
	};
}

export interface AssetNetworkValidationResult {
	errors: AssetFieldErrors;
	input: AssetNetworkInput | null;
}

export function validateAssetNetworkForm(
	cidr: string,
	note: string
): AssetNetworkValidationResult {
	const errors: AssetFieldErrors = {};
	const checked = validateIpOrCidr(cidr);
	if (!checked.ok) {
		errors.cidr = checked.error;
	}
	if (Object.keys(errors).length > 0) {
		return { errors, input: null };
	}
	return {
		errors,
		input: { cidr: checked.ok ? checked.value : cidr.trim(), note: optionalText(note) }
	};
}

export interface AssetErrorView {
	message: string;
	fieldErrors: AssetFieldErrors;
}

function fieldMessage(field: AssetFieldKey, detail: string): string {
	switch (field) {
		case 'name':
			return detail.includes('empty') ? '资产名称不能为空' : '资产名称无效，请检查填写内容';
		case 'asset_type':
			return '请选择有效的资产类型';
		case 'criticality':
			return '请选择有效的关键级别';
		case 'cidr':
			return detail.includes('empty') ? 'CIDR 不能为空' : 'CIDR 无效，请检查填写内容';
		default:
			return '请求参数无效';
	}
}

function assetConflictMessage(detail: string): string {
	const trimmed = detail.trim();
	if (/already exists/i.test(trimmed)) return '资产名称或网段已被占用。';
	if (/overlap/i.test(trimmed)) return '资产网段与已有网段重叠。';
	if (/[\u4e00-\u9fff]/.test(trimmed) && !/[A-Za-z]{2,}/.test(trimmed)) {
		return `冲突：${trimmed}`;
	}
	return '资产名称或网段已被占用。';
}

/**
 * Turn an asset API failure into a Chinese message plus field-level errors.
 *
 * The backend returns `name`, `asset_type`, `criticality` and `cidr` as
 * `field` for validation failures; those map onto the matching form inputs.
 * Unknown fields or `field: "body"` (generic `AssetError::Invalid` failures)
 * are shown as a form/page-level error instead.
 */
export function describeAssetError(error: unknown): AssetErrorView {
	if (error instanceof ApiError) {
		if (error.status === 400) {
			const known =
				error.field && (ASSET_FIELD_KEYS as readonly string[]).includes(error.field)
					? (error.field as AssetFieldKey)
					: null;
			if (known) {
				return {
					message: known === 'cidr' ? '请修正网段输入' : '请修正表单中标出的字段',
					fieldErrors: { [known]: fieldMessage(known, error.detail) }
				};
			}
			return { message: '提交内容无效，请检查填写内容。', fieldErrors: {} };
		}
		if (error.status === 409) {
			return { message: assetConflictMessage(error.detail), fieldErrors: {} };
		}
		if (error.status === 404) {
			return { message: '资产不存在或已被删除，请刷新列表。', fieldErrors: {} };
		}
		if (error.status === 401) {
			return { message: '登录状态已失效，请重新登录。', fieldErrors: {} };
		}
		if (error.status === 403) {
			return {
				message:
					error.code === 'csrf_failed'
						? '凭证已过期，请刷新页面或重新登录。'
						: '当前账号无权执行此操作。',
				fieldErrors: {}
			};
		}
		if (error.status === 503) {
			return { message: '服务暂不可用，请稍后重试。', fieldErrors: {} };
		}
		return { message: '请求失败，请稍后重试。', fieldErrors: {} };
	}
	if (error instanceof Error) {
		return { message: '无法连接服务，请确认服务已启动或联系管理员。', fieldErrors: {} };
	}
	return { message: '请求失败，请稍后重试。', fieldErrors: {} };
}

/** Asset writes are admin-only (backend RBAC); use `effective_role`. */
export function canWriteAssets(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	return user?.effective_role === 'admin';
}

export interface AssetMutationState {
	saving: boolean;
	deletingId: string | null;
	networkBusy: boolean;
}

/** True while any asset save, delete or network mutation is in flight. */
export function assetMutationBusy(state: AssetMutationState): boolean {
	return state.saving || state.deletingId !== null || state.networkBusy;
}

/** Card-level write buttons stay disabled for non-admin users and while busy. */
export function assetActionsDisabled(
	user: Pick<Me, 'effective_role'> | null | undefined,
	mutationBusy: boolean
): boolean {
	return !canWriteAssets(user) || mutationBusy;
}

export function assetReadOnlyReason(user: Pick<Me, 'effective_role'> | null | undefined): string {
	if (!user) return '未登录或会话不可用，资产仅可查看。';
	if (user.effective_role === 'admin') return '';
	if (user.effective_role === 'viewer') {
		return '当前账号为只读，可查看资产与网段，仅管理员可新增、编辑、删除资产或调整网段。';
	}
	return '当前账号为分析员，可查看资产与网段，仅管理员可新增、编辑、删除资产或调整网段。';
}
