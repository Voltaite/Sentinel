import { describe, expect, it } from 'vitest';

import { ApiError, type Asset } from '../api/client';
import {
	assetActionsDisabled,
	assetMutationBusy,
	assetReadOnlyReason,
	assetToForm,
	assetTypeLabel,
	canWriteAssets,
	criticalityMeta,
	describeAssetError,
	emptyAssetForm,
	parseTags,
	validateAssetForm,
	validateAssetNetworkForm,
	validateIpOrCidr
} from './model';

describe('asset labels and tag parsing', () => {
	it('maps asset types and criticalities to Chinese labels', () => {
		expect(assetTypeLabel('host')).toBe('主机');
		expect(assetTypeLabel('network')).toBe('网络');
		expect(assetTypeLabel('other')).toBe('其他');
		expect(criticalityMeta('critical').label).toBe('关键');
		expect(criticalityMeta('medium').label).toBe('中');
		expect(criticalityMeta('custom').label).toBe('custom');
	});

	it('uses thin sev tokens for criticality badges instead of solid fills', () => {
		expect(criticalityMeta('critical').className).toBe(
			'border border-sev1-line bg-sev1-bg text-sev1'
		);
		expect(criticalityMeta('high').className).toBe(
			'border border-sev2-line bg-sev2-bg text-sev2'
		);
		expect(criticalityMeta('medium').className).toBe(
			'border border-sev3-line bg-sev3-bg text-sev3'
		);
		expect(criticalityMeta('low').className).toBe(
			'border border-sev4-line bg-sev4-bg text-sev4'
		);
		for (const level of ['critical', 'high', 'medium', 'low', 'custom']) {
			const className = criticalityMeta(level).className;
			expect(className).not.toContain('text-on-primary');
			expect(className).not.toMatch(/\bbg-sev\d\b(?!-)/);
		}
	});

	it('parses tags split by ASCII comma, Chinese comma or newlines', () => {
		expect(parseTags(' pci, 生产，对外\n  , ')).toEqual(['pci', '生产', '对外']);
		expect(parseTags('   ')).toEqual([]);
	});
});

describe('IP and CIDR validation', () => {
	it('accepts IPv4 addresses and prefixes within range', () => {
		expect(validateIpOrCidr('10.0.0.1')).toEqual({ ok: true, value: '10.0.0.1' });
		expect(validateIpOrCidr(' 10.1.0.0/16 ')).toEqual({ ok: true, value: '10.1.0.0/16' });
		// The backend masks host bits and canonicalises; validation only checks the shape.
		expect(validateIpOrCidr('10.1.2.3/16').ok).toBe(true);
		expect(validateIpOrCidr('0.0.0.0/0').ok).toBe(true);
		expect(validateIpOrCidr('192.168.1.1/32').ok).toBe(true);
	});

	it('rejects malformed IPv4 and out-of-range prefixes', () => {
		expect(validateIpOrCidr('').ok).toBe(false);
		expect(validateIpOrCidr('   ').ok).toBe(false);
		expect(validateIpOrCidr('256.0.0.1').ok).toBe(false);
		expect(validateIpOrCidr('1.2.3').ok).toBe(false);
		expect(validateIpOrCidr('010.1.1.1').ok).toBe(false);
		expect(validateIpOrCidr('10.0.0.1/33').ok).toBe(false);
		expect(validateIpOrCidr('10.0.0.1/x').ok).toBe(false);
		expect(validateIpOrCidr('10.0.0.1/1/2').ok).toBe(false);
		expect(validateIpOrCidr('10.0.0.1/').ok).toBe(false);
	});

	it('accepts IPv6 addresses, prefixes and IPv4-mapped forms', () => {
		expect(validateIpOrCidr('2001:db8::/32').ok).toBe(true);
		expect(validateIpOrCidr('::1').ok).toBe(true);
		expect(validateIpOrCidr('fe80::1%eth0').ok).toBe(false);
		expect(validateIpOrCidr('::ffff:192.0.2.1').ok).toBe(true);
		expect(validateIpOrCidr('1:2:3:4:5:6:7:8/128').ok).toBe(true);
	});

	it('rejects malformed IPv6 and out-of-range prefixes', () => {
		expect(validateIpOrCidr('2001:db8:::1').ok).toBe(false);
		expect(validateIpOrCidr('1::2::3').ok).toBe(false);
		expect(validateIpOrCidr('1:2:3:4:5:6:7:8:9').ok).toBe(false);
		expect(validateIpOrCidr('gggg::1').ok).toBe(false);
		expect(validateIpOrCidr(':::1').ok).toBe(false);
		expect(validateIpOrCidr('2001:db8::/129').ok).toBe(false);
		expect(validateIpOrCidr('2001:db8::/abc').ok).toBe(false);
	});
});

describe('asset form validation and request mapping', () => {
	it('starts with host/medium defaults and converts an asset back to form values', () => {
		expect(emptyAssetForm()).toMatchObject({
			name: '',
			asset_type: 'host',
			criticality: 'medium'
		});
		const asset: Asset = {
			id: 'a-1',
			name: 'db-1',
			asset_type: 'host',
			criticality: 'high',
			group: '核心',
			owner: null,
			tags: ['pci', 'prod'],
			description: null,
			networks: []
		};
		expect(assetToForm(asset)).toEqual({
			name: 'db-1',
			asset_type: 'host',
			criticality: 'high',
			group: '核心',
			owner: '',
			tags: 'pci, prod',
			description: '',
			originalTags: ['pci', 'prod'],
			tagsEdited: false
		});
	});

	it('requires a non-empty name and valid type/criticality', () => {
		const missing = validateAssetForm({ ...emptyAssetForm(), name: '   ' });
		expect(missing.input).toBeNull();
		expect(missing.errors.name).toContain('不能为空');

		const badType = validateAssetForm({
			...emptyAssetForm(),
			name: 'x',
			asset_type: 'switch'
		});
		expect(badType.errors.asset_type).toContain('请选择有效');
		expect(badType.input).toBeNull();

		const badCriticality = validateAssetForm({
			...emptyAssetForm(),
			name: 'x',
			criticality: 'urgent'
		});
		expect(badCriticality.errors.criticality).toContain('请选择有效');
	});

	it('trims fields and converts empty optional fields to null', () => {
		const result = validateAssetForm({
			name: ' web-1 ',
			asset_type: 'application',
			criticality: 'critical',
			group: ' 核心 ',
			owner: '  ',
			tags: 'pci, 对外 ',
			description: ''
		});
		expect(result.errors).toEqual({});
		expect(result.input).toEqual({
			name: 'web-1',
			asset_type: 'application',
			criticality: 'critical',
			group: '核心',
			owner: null,
			tags: ['pci', '对外'],
			description: null
		});
	});

	it('preserves original tags containing commas/newlines until the tag input is edited', () => {
		const asset: Asset = {
			id: 'a-2',
			name: 'legacy',
			asset_type: 'host',
			criticality: 'medium',
			group: null,
			owner: null,
			tags: ['a,b', 'line\nbreak', ' pci '],
			description: null,
			networks: []
		};
		const form = assetToForm(asset);
		const untouched = validateAssetForm(form);
		expect(untouched.input?.tags).toEqual(['a,b', 'line\nbreak', ' pci ']);

		const edited = validateAssetForm({ ...form, tags: 'x, y，z', tagsEdited: true });
		expect(edited.input?.tags).toEqual(['x', 'y', 'z']);
	});

	it('validates the network form and keeps a trimmed CIDR plus note', () => {
		const bad = validateAssetNetworkForm('10.1.0.0/40', '');
		expect(bad.input).toBeNull();
		expect(bad.errors.cidr).toContain('0-32');

		const empty = validateAssetNetworkForm(' ', '');
		expect(empty.errors.cidr).toContain('请输入');

		const good = validateAssetNetworkForm(' 10.1.0.0/16 ', ' 办公网 ');
		expect(good.errors).toEqual({});
		expect(good.input).toEqual({ cidr: '10.1.0.0/16', note: '办公网' });
	});
});

describe('asset error mapping and permissions', () => {
	it('shows real backend body 400 errors as a page/form-level message', () => {
		const bodyErr = describeAssetError(
			new ApiError(
				400,
				'invalid_argument',
				'unknown asset type "switch"; expected host, network, service, application or other',
				{ field: 'body' }
			)
		);
		expect(bodyErr.message).toContain('提交内容无效');
		expect(bodyErr.message).not.toContain('unknown asset type');
		expect(bodyErr.fieldErrors).toEqual({});

		const noField = describeAssetError(new ApiError(400, 'invalid_argument', 'name must not be empty'));
		expect(noField.message).toContain('提交内容无效');
		expect(noField.fieldErrors).toEqual({});

		const invalidCidr = describeAssetError(
			new ApiError(400, 'invalid_argument', '"bad/cidr" is not an IP address', { field: 'body' })
		);
		expect(invalidCidr.fieldErrors).toEqual({});
		expect(invalidCidr.message).toContain('提交内容无效');
		expect(invalidCidr.message).not.toContain('is not an IP address');
	});

	it('maps name, asset_type, criticality and cidr 400 fields onto form fields', () => {
		const nameErr = describeAssetError(
			new ApiError(400, 'invalid_argument', 'name must not be empty', { field: 'name' })
		);
		expect(nameErr.message).toContain('修正表单');
		expect(nameErr.fieldErrors.name).toBe('资产名称不能为空');

		const typeErr = describeAssetError(
			new ApiError(400, 'invalid_argument', 'unknown asset type', { field: 'asset_type' })
		);
		expect(typeErr.message).toContain('修正表单');
		expect(typeErr.fieldErrors.asset_type).toContain('请选择有效');

		const criticalityErr = describeAssetError(
			new ApiError(400, 'invalid_argument', 'unknown criticality', { field: 'criticality' })
		);
		expect(criticalityErr.message).toContain('修正表单');
		expect(criticalityErr.fieldErrors.criticality).toContain('请选择有效');

		const cidrErr = describeAssetError(
			new ApiError(400, 'invalid_argument', 'cidr must not be empty', { field: 'cidr' })
		);
		expect(cidrErr.message).toContain('网段');
		expect(cidrErr.fieldErrors.cidr).toBe('CIDR 不能为空');
	});

	it('falls back to a page-level error for unknown 400 fields', () => {
		const unknown = describeAssetError(
			new ApiError(400, 'invalid_argument', 'something odd', { field: 'mystery' })
		);
		expect(unknown.fieldErrors).toEqual({});
		expect(unknown.message).toContain('提交内容无效');
		expect(unknown.message).not.toContain('something odd');
	});

	it('describes conflicts, missing assets and other failures in Chinese', () => {
		const conflict = describeAssetError(
			new ApiError(409, 'conflict', 'an asset named "db-1" already exists')
		);
		expect(conflict.message).toContain('已被占用');
		expect(conflict.message).not.toContain('already exists');

		expect(describeAssetError(new ApiError(404, 'not_found', 'asset x')).message).toContain(
			'不存在'
		);
		expect(describeAssetError(new ApiError(403, 'forbidden', 'no')).message).toContain('无权');
		const networkError = describeAssetError(new Error('network down'));
		expect(networkError.message).toBe('无法连接服务，请确认服务已启动或联系管理员。');
		expect(networkError.message).not.toContain('network down');
		expect(describeAssetError(new ApiError(500, 'internal', 'boom')).message).toBe(
			'请求失败，请稍后重试。'
		);
		const invalidName = describeAssetError(
			new ApiError(400, 'invalid_argument', 'name has bad chars', { field: 'name' })
		);
		expect(invalidName.fieldErrors.name).toBe('资产名称无效，请检查填写内容');
		expect(invalidName.fieldErrors.name).not.toContain('name');
	});

	it('allows writes only for effective_role=admin', () => {
		expect(canWriteAssets({ effective_role: 'admin' })).toBe(true);
		expect(canWriteAssets({ effective_role: 'analyst' })).toBe(false);
		expect(canWriteAssets({ effective_role: 'viewer' })).toBe(false);
		expect(canWriteAssets(null)).toBe(false);
		// A read-scope token caps an admin account at viewer.
		expect(canWriteAssets({ effective_role: 'viewer' })).toBe(false);
		expect(assetReadOnlyReason({ effective_role: 'viewer' })).toContain('只读');
		expect(assetReadOnlyReason({ effective_role: 'viewer' })).not.toContain('viewer');
		expect(assetReadOnlyReason({ effective_role: 'analyst' })).toContain('分析员');
		expect(assetReadOnlyReason({ effective_role: 'analyst' })).not.toContain('analyst');
		expect(assetReadOnlyReason(null)).toContain('未登录');
		expect(assetReadOnlyReason({ effective_role: 'admin' })).toBe('');
	});

	it('locks card-level actions during saves, deletes or network mutations', () => {
		expect(assetMutationBusy({ saving: false, deletingId: null, networkBusy: false })).toBe(false);
		expect(assetMutationBusy({ saving: true, deletingId: null, networkBusy: false })).toBe(true);
		expect(assetMutationBusy({ saving: false, deletingId: 'a-1', networkBusy: false })).toBe(true);
		expect(assetMutationBusy({ saving: false, deletingId: null, networkBusy: true })).toBe(true);
		expect(assetActionsDisabled({ effective_role: 'admin' }, false)).toBe(false);
		expect(assetActionsDisabled({ effective_role: 'admin' }, true)).toBe(true);
		expect(assetActionsDisabled({ effective_role: 'viewer' }, false)).toBe(true);
		expect(assetActionsDisabled(null, false)).toBe(true);
	});
});
