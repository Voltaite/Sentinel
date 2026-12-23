import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function readSource(name: string): string {
	return readFileSync(new URL(name, import.meta.url), 'utf8');
}

describe('save.svelte.ts contract', () => {
	const source = readSource('./save.svelte.ts');

	it('exports the six fixed controller functions', () => {
		for (const name of [
			'startSave',
			'retryFailedItems',
			'discardFailedItems',
			'refreshBaseline',
			'continueRestartWait',
			'retryRestartCheck'
		]) {
			expect(source).toMatch(new RegExp(`export\\s+(?:async\\s+)?function\\s+${name}\\b`));
		}
	});

	it('keeps the queue in memory only and uses the real API adapters', () => {
		expect(source).not.toMatch(/localStorage|sessionStorage|indexedDB|document\.cookie/);
		expect(source).toContain("from './queue.svelte'");
		expect(source).toContain("from './executor'");
		expect(source).toMatch(/from '\.\.\/auth\/session'/);
		expect(source).toMatch(/from '\.\.\/api\/client'/);
		expect(source).toContain('refreshSession');
		expect(source).toContain('cancellableSleep');
	});
});

describe('executor.ts structure', () => {
	const source = readSource('./executor.ts');

	it('declares the fixed stage order and Chinese labels', () => {
		for (const stage of [
			'validate',
			'business',
			'config',
			'restart',
			'post-config',
			'rule-tasks',
			'credentials',
			'done'
		]) {
			expect(source).toContain(`'${stage}'`);
		}
		for (const label of [
			'校验更改',
			'业务写入',
			'写入并应用配置',
			'重启服务',
			'配置后动作',
			'规则任务',
			'一次性凭据',
			'完成'
		]) {
			expect(source).toContain(label);
		}
	});

	it('documents the future stage and action handler extension points', () => {
		expect(source).toContain('businessStage');
		expect(source).toContain('ruleTasksStage');
		expect(source).toContain('credentialsStage');
		expect(source).toContain('actionHandlers');
		expect(source).toContain('isDeleteOp');
	});
});

describe('paused restart watch contract', () => {
	it('supports paused watches in both controller and executor', () => {
		expect(readSource('./save.svelte.ts')).toContain("watch.status === 'paused'");
		const executor = readSource('./executor.ts');
		expect(executor).toContain("status: 'paused'");
		expect(readSource('./types.ts')).toContain("'paused'");
	});
});

describe('restart check race guards (F3/F4 contract)', () => {
	it('tracks epoch/in-flight state and guards controller entries', () => {
		const save = readSource('./save.svelte.ts');
		expect(save).toContain('pendingState.restartCheckInFlight');
		expect(save).toContain('pendingState.resetEpoch');
		expect(save).toContain('pendingState.resetEpoch === epoch');
		expect(save).toContain('activeRun.epoch');
		expect(save).toContain('activeRun?.promise === run');
		expect(save).toContain('finally');
		const executor = readSource('./executor.ts');
		expect(executor).toContain('isResetEpochStale');
		expect(executor).toContain('outcome: \'stale\'');
		const types = readSource('./types.ts');
		expect(types).toContain('resetEpoch');
		expect(types).toContain('restartCheckInFlight');
	});
});

describe('health probe timeout contract', () => {
	it('passes an abort signal and avoids bare probeHealth calls', () => {
		const executor = readSource('./executor.ts');
		expect(executor).toContain('probeHealthWithTimeout');
		expect(executor).toContain('probeHealth({ signal: controller.signal })');
		expect(executor).toContain('probeHealth({ signal })');
		expect(executor).not.toContain('ctx.api.probeHealth();');
	});
});
