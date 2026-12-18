import { describe, expect, it } from 'vitest';

import {
	averagePacketRate,
	formatPercentOf,
	formatRate,
	formatRatioPercent,
	formatSensorJson,
	formatUptime,
	okBadge,
	pcapModeLabel,
	pcapRestartLabel,
	pcapUsage,
	queueUsage,
	safeRatio,
	sensorBlockIssues,
	sensorHealth,
	shouldPollSensorTick,
	spoolUsage,
	yesNoBadge
} from './format';

const baseStatus = {
	capture: { eve_connected: true },
	ingest: { clickhouse_healthy: true },
	storage: { clickhouse: 'ok', schema_ready: true }
};

describe('sensor response structure and polling guards', () => {
	it('flags non-objects and missing top-level blocks without throwing', () => {
		expect(sensorBlockIssues(null)).toEqual(['响应不是 JSON 对象']);
		expect(sensorBlockIssues([])).toEqual(['响应不是 JSON 对象']);
		expect(sensorBlockIssues('nope')).toEqual(['响应不是 JSON 对象']);

		const missing = sensorBlockIssues({
			storage: 'bad',
			capture: null,
			ingest: 'bad',
			spool: []
		});
		expect(missing).toHaveLength(4);
		expect(missing[0]).toContain('capture');
		expect(missing[1]).toContain('ingest');
		expect(missing[2]).toContain('spool');
		expect(missing[3]).toBe('缺少或无效的顶层块：storage');

		expect(
			sensorBlockIssues({
				capture: {},
				ingest: {},
				spool: {},
				storage: {},
				pcap: 'bad'
			})
		).toEqual(['顶层块 pcap 不是对象或 null']);

		expect(
			sensorBlockIssues({
				capture: {},
				ingest: {},
				spool: {},
				storage: {},
				pcap: null,
				pcap_policy: { mode: 'alerts' }
			})
		).toEqual([]);

		expect(
			sensorBlockIssues({
				capture: {},
				ingest: {},
				spool: {},
				storage: {},
				pcap_policy: 'bad'
			})
		).toEqual(['顶层块 pcap_policy 不是对象']);
	});

	it('runs a poll tick only while mounted and idle', () => {
		expect(shouldPollSensorTick(true, false, false)).toBe(true);
		expect(shouldPollSensorTick(false, false, false)).toBe(false);
		expect(shouldPollSensorTick(true, true, false)).toBe(false);
		expect(shouldPollSensorTick(true, false, true)).toBe(false);
	});
});

describe('sensor health badges', () => {
	it('reports healthy when storage, schema, writer and EVE are all good', () => {
		const health = sensorHealth(baseStatus);
		expect(health.state).toBe('healthy');
		expect(health.badge.label).toBe('健康');
	});

	it('reports attention when only the EVE socket is disconnected', () => {
		const health = sensorHealth({
			...baseStatus,
			capture: { eve_connected: false }
		});
		expect(health.state).toBe('attention');
		expect(health.badge.label).toContain('EVE');
	});

	it('reports degraded when storage, schema or the last write is bad', () => {
		expect(
			sensorHealth({
				...baseStatus,
				storage: { clickhouse: 'degraded', schema_ready: false }
			}).state
		).toBe('degraded');
		expect(
			sensorHealth({
				...baseStatus,
				storage: { clickhouse: 'ok', schema_ready: false }
			}).state
		).toBe('degraded');
		expect(
			sensorHealth({
				...baseStatus,
				ingest: { clickhouse_healthy: false }
			}).state
		).toBe('degraded');
	});

	it('builds ok/yes-no badges', () => {
		expect(okBadge(true).label).toBe('正常');
		expect(okBadge(false, '正常', '降级').label).toBe('降级');
		expect(yesNoBadge(true).label).toBe('已连接');
		expect(yesNoBadge(false).label).toBe('未连接');
	});
});

describe('sensor metric formatting', () => {
	it('computes bounded ratios and percent strings', () => {
		expect(safeRatio(5, 10)).toBe(0.5);
		expect(safeRatio(1, 0)).toBeNull();
		expect(safeRatio(1, -1)).toBeNull();
		expect(safeRatio(20, 10)).toBe(1);
		expect(formatRatioPercent(null)).toBe('—');
		expect(formatRatioPercent(0.125)).toBe('12.5%');
		expect(formatPercentOf(1, 4)).toBe('25.0%');
		expect(formatPercentOf(1, 0)).toBe('—');
	});

	it('derives an average packet rate and formats it', () => {
		expect(averagePacketRate(100, 0)).toBeNull();
		expect(averagePacketRate(1000, 10)).toBe(100);
		expect(formatRate(null)).toBe('—');
		expect(formatRate(12.34)).toBe('12.3/s');
		expect(formatRate(1234.6)).toBe('1,235/s');
		expect(formatRate(50, ' 包/秒')).toBe('50.0 包/秒');
	});

	it('formats uptime in Chinese units', () => {
		expect(formatUptime(0)).toBe('0 秒');
		expect(formatUptime(5)).toBe('5 秒');
		expect(formatUptime(65)).toBe('1 分 5 秒');
		expect(formatUptime(3661)).toBe('1 小时 1 分 1 秒');
		expect(formatUptime(90_061)).toBe('1 天 1 小时 1 分');
		expect(formatUptime(-1)).toBe('—');
	});

	it('computes queue and spool usage ratios', () => {
		expect(queueUsage({ queue_depth: 25, queue_capacity: 100 })).toEqual({
			depth: 25,
			capacity: 100,
			ratio: 0.25
		});
		expect(spoolUsage({ bytes: 512, files: 10, max_bytes: 1024, max_files: 20 })).toEqual({
			byteRatio: 0.5,
			fileRatio: 0.5
		});
		expect(queueUsage({ queue_depth: 0, queue_capacity: 0 }).ratio).toBeNull();
	});

	it('formats PCAP policy mode and directory usage ratios', () => {
		expect(pcapModeLabel('alerts')).toContain('alerts');
		expect(pcapModeLabel('all')).toContain('全流量');
		expect(pcapModeLabel('off')).toContain('关闭');
		expect(pcapModeLabel('weird')).toContain('未知');
		expect(pcapModeLabel(null)).toBe('—');
		expect(pcapRestartLabel(true)).toContain('需重启');
		expect(pcapRestartLabel(false)).toBe('否');
		expect(
			pcapUsage({
				flows_bytes: 512,
				flows_max_bytes: 1024,
				ring_bytes: 256,
				ring_budget_bytes: 1024
			})
		).toEqual({ flowsByteRatio: 0.5, ringByteRatio: 0.25 });
		expect(
			pcapUsage({
				flows_bytes: 0,
				flows_max_bytes: 0,
				ring_bytes: 5,
				ring_budget_bytes: 0
			})
		).toEqual({ flowsByteRatio: null, ringByteRatio: null });
	});

	it('pretty prints JSON', () => {
		expect(formatSensorJson({ id: 's1' })).toContain('"id": "s1"');
	});
});
