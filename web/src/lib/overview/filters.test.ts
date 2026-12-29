import { describe, expect, it } from 'vitest';

import { emptyAlertFilters, type AlertFilters } from '../alerts/filters';
import { describeAlertFilterChips, removeAlertFilterChip, statusFilterLabel } from './filters';

function sampleFilters(): AlertFilters {
	return {
		...emptyAlertFilters(),
		q: 'ssh',
		from: '2026-12-19T01:00:00Z',
		to: '2026-12-20T01:00:00Z',
		severity: [1, 3],
		event_type: 'scan_probe,brute_force',
		sensor_id: 'sensor-a',
		signature_id: '2001',
		src_ip: '10.0.0.5',
		dst_ip: '10.0.0.10',
		cidr: '10.1.0.0/16',
		dst_port: '443',
		proto: 'TCP',
		asset_group: 'dmz',
		asset: 'web-1',
		asset_name: 'web,db',
		status: 'acknowledged'
	};
}

describe('describeAlertFilterChips', () => {
	it('lists Chinese chips in a stable order with labels and values', () => {
		const chips = describeAlertFilterChips(sampleFilters());
		expect(chips.map((chip) => chip.label)).toEqual([
			'搜索',
			'时间范围',
			'严重级别',
			'事件类型',
			'传感器',
			'规则编号',
			'来源 IP',
			'目标 IP',
			'CIDR 网段',
			'目的端口',
			'协议',
			'资产组',
			'资产',
			'资产名称',
			'处置状态'
		]);
		const byKey = Object.fromEntries(chips.map((chip) => [chip.key, chip.value]));
		expect(byKey.range).toBe('2026-12-19 09:00 – 2026-12-20 09:00');
		expect(byKey.severity).toBe('严重、中');
		expect(byKey.event_type).toBe('扫描探测、暴力破解');
		expect(byKey.src_ip).toBe('10.0.0.5');
		expect(byKey.cidr).toBe('10.1.0.0/16');
		expect(byKey.dst_port).toBe('443');
		expect(byKey.proto).toBe('TCP');
		expect(byKey.status).toBe('已确认');
	});

	it('renders status=untriaged as Chinese 未处置', () => {
		expect(statusFilterLabel('untriaged')).toBe('未处置');
		expect(statusFilterLabel('open')).toBe('待处理');
		expect(statusFilterLabel('false_positive')).toBe('误报');
		const chips = describeAlertFilterChips({
			...emptyAlertFilters(),
			status: 'untriaged'
		});
		expect(chips).toEqual([{ key: 'status', label: '处置状态', value: '未处置' }]);
	});

	it('does not render a host_compromised chip (dashboard drops the parameter)', () => {
		expect(
			describeAlertFilterChips({ ...emptyAlertFilters(), host_compromised: true })
		).toEqual([]);
	});

	it('omits empty filters and uses open-ended range labels', () => {
		expect(describeAlertFilterChips(emptyAlertFilters())).toEqual([]);
		const fromOnly = describeAlertFilterChips({
			...emptyAlertFilters(),
			from: '2026-12-19T01:00:00Z'
		});
		expect(fromOnly).toHaveLength(1);
		expect(fromOnly[0]).toMatchObject({ key: 'range', label: '时间范围' });
		expect(fromOnly[0].value).toBe('2026-12-19 09:00 – 现在');

		const toOnly = describeAlertFilterChips({
			...emptyAlertFilters(),
			to: '2026-12-20T01:00:00Z'
		});
		expect(toOnly).toHaveLength(1);
		expect(toOnly[0]).toMatchObject({
			key: 'range',
			label: '时间范围',
			value: '最早 – 2026-12-20 09:00'
		});
	});
});

describe('removeAlertFilterChip', () => {
	it('removes one condition without mutating or dropping the others', () => {
		const filters = sampleFilters();
		const withoutSource = removeAlertFilterChip(filters, 'src_ip');
		expect(withoutSource.src_ip).toBe('');
		expect(withoutSource.dst_ip).toBe('10.0.0.10');
		expect(withoutSource.event_type).toBe('scan_probe,brute_force');
		expect(filters.src_ip).toBe('10.0.0.5');

		const withoutRange = removeAlertFilterChip(filters, 'range');
		expect(withoutRange.from).toBe('');
		expect(withoutRange.to).toBe('');
		expect(withoutRange.sensor_id).toBe('sensor-a');

		const withoutSeverity = removeAlertFilterChip(filters, 'severity');
		expect(withoutSeverity.severity).toEqual([]);
		expect(withoutSeverity.signature_id).toBe('2001');
		expect(filters.severity).toEqual([1, 3]);

		const withoutProto = removeAlertFilterChip(filters, 'proto');
		expect(withoutProto.proto).toBe('');
		expect(withoutProto.dst_port).toBe('443');
		expect(filters.proto).toBe('TCP');
	});
});
