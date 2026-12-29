import { expect, test, type Page } from '@playwright/test';

import {
	loginAs,
	openAlertDrawer,
	saveAll,
	selectAlertDrawerTab,
	selectSettingsGroup,
	selectSettingsTab,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, SCAN_ALERT } from '../seed-data';
import { readState } from '../state';

const VIEWER_ALERT_ID = HIGH_ALERT.alertId;
const ANALYST_ALERT_ID = SCAN_ALERT.alertId;

function aiPath(alertId: string, suffix = ''): RegExp {
	return new RegExp(`/api/v1/alerts/${alertId}/ai${suffix}(?:\\?.*)?$`);
}

const PARSED_VERDICT = {
	verdict: 'true_positive',
	confidence: 92,
	summary: '确认存在攻击行为',
	reasons: ['命中高危漏洞利用规则', '目标为关键业务资产'],
	suggested_action: '立即隔离目标主机并检查 Web 访问日志',
	missing_context: ['缺少完整 HTTP 请求体']
};

function savedContext(alertId: string): Record<string, unknown> {
	return {
		alert: {
			alert_id: alertId,
			signature: HIGH_ALERT.signature,
			severity: HIGH_ALERT.severity
		},
		related: { window_seconds: 3600, count: 2 }
	};
}

function verdictMessageRow(
	alertId: string,
	overrides: Record<string, unknown> = {}
): Record<string, unknown> {
	return {
		id: 'verdict-1',
		alert_id: alertId,
		seq: 1,
		kind: 'verdict',
		content: JSON.stringify(PARSED_VERDICT),
		context_json: savedContext(alertId),
		parsed: PARSED_VERDICT,
		model: 'gpt-test',
		actor_id: 'user-analyst',
		actor_name: 'e2e-analyst',
		complete: true,
		created_at: '2026-12-16T03:04:05Z',
		...overrides
	};
}

function savedVerdictEntry(
	alertId: string,
	overrides: Record<string, unknown> = {}
): Record<string, unknown> {
	return {
		message_id: 'verdict-1',
		parsed: PARSED_VERDICT,
		raw: JSON.stringify(PARSED_VERDICT),
		model: 'gpt-test',
		created_at: '2026-12-16T03:04:05Z',
		...overrides
	};
}

function savedMessages(alertId: string): Record<string, unknown>[] {
	return [
		verdictMessageRow(alertId),
		{
			id: 'question-1',
			alert_id: alertId,
			seq: 2,
			kind: 'question',
			content: '为什么判定为真实入侵？',
			context_json: null,
			model: null,
			actor_id: 'user-analyst',
			actor_name: 'e2e-analyst',
			complete: true,
			created_at: '2026-12-16T03:05:00Z'
		},
		{
			id: 'answer-1',
			alert_id: alertId,
			seq: 3,
			kind: 'answer',
			content: '第一行回答\n第二行包含 <b>不是 HTML</b> 的文本',
			context_json: null,
			model: 'gpt-test',
			actor_id: null,
			actor_name: null,
			complete: true,
			created_at: '2026-12-16T03:05:01Z'
		}
	];
}

function analyzePayload(
	alertId: string,
	summary = '确认存在扫描探测行为',
	messageId = 'verdict-new'
): Record<string, unknown> {
	const parsed = {
		verdict: 'true_positive',
		confidence: 92,
		summary,
		reasons: ['短时间内命中多个端口', '源地址无可信资产记录'],
		suggested_action: '封禁源地址并核查目标主机暴露面',
		missing_context: ['缺少历史告警基线']
	};
	const raw = JSON.stringify(parsed);
	const context = savedContext(alertId);
	return {
		verdict: parsed,
		raw,
		message: verdictMessageRow(alertId, {
			id: messageId,
			content: raw,
			parsed,
			context_json: context,
			created_at: '2026-12-16T03:10:00Z'
		}),
		context
	};
}

function sseEvent(event: string, data: unknown): string {
	return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

function doneAnswerMessage(
	alertId: string,
	content: string,
	seq = 3,
	id = 'answer-new'
): Record<string, unknown> {
	return {
		id,
		alert_id: alertId,
		seq,
		kind: 'answer',
		content,
		context_json: null,
		model: 'gpt-test',
		actor_id: null,
		actor_name: null,
		complete: true,
		created_at: '2026-12-16T03:20:00Z'
	};
}

async function setThreadRoute(
	page: Page,
	alertId: string,
	thread: () => Record<string, unknown>
): Promise<void> {
	await page.route(aiPath(alertId), async (route) => {
		const request = route.request();
		if (request.method() !== 'GET') {
			await route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({ error: { code: 'forbidden', message: 'forbidden', field: null } })
			});
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(thread())
		});
	});
}

test('viewer reads saved AI verdict, context and conversation without write controls', async ({
	page
}) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	const writes: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'GET' || request.method() === 'HEAD') return;
		const pathname = new URL(request.url()).pathname;
		if (pathname.startsWith(`/api/v1/alerts/${VIEWER_ALERT_ID}/ai`)) {
			writes.push(`${request.method()} ${pathname}`);
		}
	});

	await setThreadRoute(page, VIEWER_ALERT_ID, () => ({
		alert_id: VIEWER_ALERT_ID,
		available: true,
		verdict: savedVerdictEntry(VIEWER_ALERT_ID),
		messages: savedMessages(VIEWER_ALERT_ID)
	}));

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await expect(panel).toBeVisible();

	await expect(panel.getByTestId('alert-ai-verdict')).toBeVisible();
	await expect(panel.getByTestId('alert-ai-verdict-badge')).toHaveText('真实入侵');
	await expect(panel.getByTestId('alert-ai-confidence')).toHaveText('92%');
	await expect(panel.getByTestId('alert-ai-summary')).toContainText('确认存在攻击行为');
	await expect(panel).toContainText('命中高危漏洞利用规则');
	await expect(panel).toContainText('立即隔离目标主机并检查 Web 访问日志');
	await expect(panel).toContainText('缺少完整 HTTP 请求体');
	await expect(panel).toContainText('模型：gpt-test');
	await expect(panel.getByTestId('alert-ai-verdict-time')).toHaveText(
		'生成时间：2026-12-16 11:04:05'
	);
	await expect(panel).toContainText('仅供辅助，不改变处置状态');

	const question = panel.getByTestId('alert-ai-question');
	await expect(question).toHaveCount(1);
	await expect(question).toContainText('e2e-analyst');
	await expect(question).toContainText('2026-12-16 11:05:00');
	await expect(question).toContainText('为什么判定为真实入侵？');
	const answer = panel.getByTestId('alert-ai-answer');
	await expect(answer).toContainText('第二行包含 <b>不是 HTML</b> 的文本');
	await expect(answer.locator('b')).toHaveCount(0);
	await expect(panel.getByTestId('alert-ai-conversation')).not.toContainText('"verdict":');
	await expect(panel.getByTestId('alert-ai-conversation')).toContainText('对话 · 1 轮');

	const context = panel.getByTestId('alert-ai-context');
	await expect(context).toBeVisible();
	await context.locator('summary').click();
	await expect(context).toHaveAttribute('open', '');
	const contextText = await context.locator('pre').textContent();
	expect(contextText).toContain(`"alert_id": "${VIEWER_ALERT_ID}"`);
	expect(contextText).toContain('"window_seconds": 3600');

	for (const name of ['AI 研判', '重新研判', '发送', '清空']) {
		await expect(panel.getByRole('button', { name, exact: true })).toHaveCount(0);
	}
	await expect(panel.locator('textarea')).toHaveCount(0);

	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	expect(writes, 'viewer must not issue AI write requests').toEqual([]);
});

test('analyst restores saved verdict and persisted context from GET using the new DTO', async ({
	page
}) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	await setThreadRoute(page, ANALYST_ALERT_ID, () => ({
		alert_id: ANALYST_ALERT_ID,
		available: true,
		verdict: savedVerdictEntry(ANALYST_ALERT_ID, {
			message_id: 'verdict-2',
			parsed: {
				...PARSED_VERDICT,
				verdict: 'false_positive',
				confidence: 81,
				summary: '恢复的已保存结论'
			},
			raw: JSON.stringify({ verdict: 'false_positive', summary: '恢复的已保存结论' }),
			created_at: '2026-12-16T04:00:00Z'
		}),
		messages: [
			verdictMessageRow(ANALYST_ALERT_ID, {
				id: 'verdict-2',
				content: JSON.stringify({ verdict: 'false_positive', summary: '恢复的已保存结论' }),
				parsed: {
					...PARSED_VERDICT,
					verdict: 'false_positive',
					confidence: 81,
					summary: '恢复的已保存结论'
				},
				context_json: { restored: { alert_id: ANALYST_ALERT_ID }, marker: 'GET 恢复上下文' },
				created_at: '2026-12-16T04:00:00Z'
			})
		]
	}));

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await expect(panel.getByTestId('alert-ai-verdict-badge')).toHaveText('误报');
	await expect(panel.getByTestId('alert-ai-confidence')).toHaveText('81%');
	await expect(panel.getByTestId('alert-ai-summary')).toContainText('恢复的已保存结论');
	await expect(panel.getByTestId('alert-ai-verdict-time')).toContainText('2026-12-16 12:00:00');
	await expect(panel.getByTestId('alert-ai-conversation')).toHaveCount(0);
	const context = panel.getByTestId('alert-ai-context');
	await expect(context).toBeVisible();
	await context.locator('summary').click();
	await expect(context.locator('pre')).toContainText('GET 恢复上下文');
	await expect(context.locator('pre')).toContainText(`"alert_id": "${ANALYST_ALERT_ID}"`);
});

test('analyst runs AI analysis, expands context, streams a follow-up and clears after confirmation', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	const payload = analyzePayload(ANALYST_ALERT_ID);
	let releaseAnalyze!: () => void;
	const analyzeGate = new Promise<void>((resolve) => {
		releaseAnalyze = resolve;
	});
	let releaseStream!: () => void;
	const streamGate = new Promise<void>((resolve) => {
		releaseStream = resolve;
	});
	let deleteCalls = 0;

	await page.route(aiPath(ANALYST_ALERT_ID), async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (pathname === `/api/v1/alerts/${ANALYST_ALERT_ID}/ai` && request.method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					alert_id: ANALYST_ALERT_ID,
					available: true,
					verdict: null,
					messages: []
				})
			});
			return;
		}
		if (pathname === `/api/v1/alerts/${ANALYST_ALERT_ID}/ai` && request.method() === 'DELETE') {
			deleteCalls += 1;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ deleted: 3 })
			});
			return;
		}
		await route.continue();
	});

	await page.route(aiPath(ANALYST_ALERT_ID, '/analyze'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		await analyzeGate;
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});

	const streamBody =
		': keep-alive\n\n' +
		sseEvent('delta', { text: '第一段' }) +
		sseEvent('delta', { text: '第二段' }) +
		sseEvent('done', {
			message: doneAnswerMessage(ANALYST_ALERT_ID, '第一段第二段')
		});
	await page.route(aiPath(ANALYST_ALERT_ID, '/messages'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		await streamGate;
		await route.fulfill({
			status: 200,
			headers: {
				'content-type': 'text/event-stream',
				'cache-control': 'no-cache'
			},
			body: streamBody
		});
	});

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await expect(panel).toBeVisible();
	const analyzeButton = panel.getByRole('button', { name: 'AI 研判', exact: true });
	await expect(analyzeButton).toBeEnabled();
	await analyzeButton.click();
	await expect(panel.getByRole('button', { name: '研判中…', exact: true })).toBeDisabled();
	await expect(panel.getByText('正在进行 AI 研判，请稍候…')).toBeVisible();
	releaseAnalyze();

	const verdictCard = panel.getByTestId('alert-ai-verdict');
	await expect(verdictCard).toBeVisible();
	await expect(panel.getByTestId('alert-ai-verdict-badge')).toHaveText('真实入侵');
	await expect(panel.getByTestId('alert-ai-confidence')).toHaveText('92%');
	await expect(panel.getByTestId('alert-ai-summary')).toContainText('确认存在扫描探测行为');
	await expect(panel).toContainText('短时间内命中多个端口');
	await expect(panel).toContainText('封禁源地址并核查目标主机暴露面');
	await expect(panel).toContainText('缺少历史告警基线');
	await expect(panel).toContainText('模型：gpt-test');
	await expect(panel.getByTestId('alert-ai-verdict-time')).toContainText(
		'2026-12-16 11:10:00'
	);
	await expect(panel).toContainText('仅供辅助，不改变处置状态');
	await expect(panel.getByRole('button', { name: '重新研判', exact: true })).toBeVisible();
	await expect(panel.getByRole('button', { name: '清空', exact: true })).toBeVisible();
	// The verdict row in messages is rendered by the card, not as a chat message.
	await expect(panel.getByTestId('alert-ai-conversation')).toHaveCount(0);

	const context = panel.getByTestId('alert-ai-context');
	await expect(context).toBeVisible();
	await expect(context).not.toHaveAttribute('open', '');
	await context.locator('summary').click();
	await expect(context).toHaveAttribute('open', '');
	const contextPre = context.locator('pre');
	await expect(contextPre).toBeVisible();
	const contextText = await contextPre.textContent();
	expect(contextText).toContain(`"alert_id": "${ANALYST_ALERT_ID}"`);
	expect(contextText).toContain('\n  "related"');
	expect(contextText).toContain('"window_seconds": 3600');

	const input = panel.locator('#alert-ai-question');
	await expect(input).toBeEnabled();
	await input.fill('为什么判定为真实入侵？');
	await input.press('Enter');
	await expect(panel.getByTestId('alert-ai-pending-question')).toContainText(
		'为什么判定为真实入侵？'
	);
	await expect(input).toBeDisabled();
	await expect(panel.getByRole('button', { name: '发送中…', exact: true })).toBeDisabled();
	releaseStream();

	const answer = panel.getByTestId('alert-ai-answer');
	await expect(answer).toContainText('第一段第二段');
	await expect(answer.locator('p')).toHaveCSS('white-space', 'pre-wrap');
	const question = panel.getByTestId('alert-ai-question');
	await expect(question).toContainText('为什么判定为真实入侵？');
	await expect(question).toContainText('e2e-analyst');
	await expect(question).toContainText(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/);
	await expect(panel.getByTestId('alert-ai-streaming-answer')).toHaveCount(0);
	await expect(panel.getByTestId('alert-ai-conversation')).toHaveAttribute('role', 'log');
	await expect(input).toBeEnabled();

	// Cancelling the confirmation must leave the verdict and thread untouched.
	page.once('dialog', (dialog) => dialog.dismiss());
	await panel.getByRole('button', { name: '清空', exact: true }).click();
	await expect(verdictCard).toBeVisible();
	await expect(answer).toContainText('第一段第二段');
	expect(deleteCalls).toBe(0);

	// Accepting the confirmation clears the thread and returns to the initial state.
	page.once('dialog', (dialog) => dialog.accept());
	await panel.getByRole('button', { name: '清空', exact: true }).click();
	await expect(verdictCard).toHaveCount(0);
	await expect(panel.getByTestId('alert-ai-conversation')).toHaveCount(0);
	await expect(panel.locator('textarea')).toHaveCount(0);
	await expect(panel.getByRole('button', { name: 'AI 研判', exact: true })).toBeVisible();
	expect(deleteCalls).toBe(1);
});

test('analyst sees unparsed verdict formatted, thinking foldable and inert text', async ({
	page
}) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	const raw =
		'<think>先检查规则命中与资产重要性</think>\n' +
		'{"verdict":"maybe","confidence":50,"summary":"<b>不是 HTML</b>","reasons":["需要更多线索"]}';
	await setThreadRoute(page, ANALYST_ALERT_ID, () => ({
		alert_id: ANALYST_ALERT_ID,
		available: true,
		verdict: savedVerdictEntry(ANALYST_ALERT_ID, {
			parsed: null,
			raw,
			model: 'gpt-test',
			created_at: '2026-12-16T03:04:05Z'
		}),
		messages: [
			verdictMessageRow(ANALYST_ALERT_ID, {
				content: raw,
				parsed: null,
				context_json: null
			})
		]
	}));

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await expect(panel.getByTestId('alert-ai-unparsed')).toHaveText('模型未按结构化格式返回');
	const hint = panel.getByTestId('alert-ai-unparsed-hint');
	await expect(hint).toContainText('未按约定 JSON 结构或字段返回');
	await expect(hint).toContainText('finish_reason');
	await expect(hint).toContainText('可点击「重新研判」重试');
	await expect(hint).toContainText('max_output_tokens');

	const thinking = panel.getByTestId('alert-ai-thinking');
	await expect(thinking).toBeVisible();
	await expect(thinking).not.toHaveAttribute('open', '');
	await expect(thinking.locator('summary')).toContainText('模型思考过程');
	await thinking.locator('summary').click();
	await expect(thinking).toHaveAttribute('open', '');
	await expect(panel.getByTestId('alert-ai-thinking-text')).toContainText(
		'先检查规则命中与资产重要性'
	);

	const rawBody = panel.getByTestId('alert-ai-raw-body');
	await expect(rawBody).toBeVisible();
	const rawText = await rawBody.textContent();
	expect(rawText).toContain('\n  "verdict": "maybe",');
	expect(rawText).toContain('\n  "confidence": 50,');
	expect(rawText).toContain('\n  "summary": "<b>不是 HTML</b>",');
	expect(rawText).not.toContain('<think>');
	await expect(panel.getByTestId('alert-ai-verdict').locator('b')).toHaveCount(0);
	await expect(rawBody).toHaveCSS('white-space', 'pre-wrap');
	await expect(panel).toContainText('模型返回内容（已格式化 JSON）');
	await expect(panel.getByTestId('alert-ai-context')).toHaveCount(0);
	await expect(panel.getByTestId('alert-ai-conversation')).toHaveCount(0);
	await expect(panel.getByRole('button', { name: '重新研判', exact: true })).toBeVisible();
});

test('viewer sees unparsed fallback without write controls or context fold', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	const raw =
		'<think>只读思考</think>\n{"summary":"<b>不是 HTML</b>","confidence":70}';
	await setThreadRoute(page, VIEWER_ALERT_ID, () => ({
		alert_id: VIEWER_ALERT_ID,
		available: true,
		verdict: savedVerdictEntry(VIEWER_ALERT_ID, {
			parsed: null,
			raw,
			model: 'gpt-test',
			created_at: '2026-12-16T03:04:05Z'
		}),
		messages: [
			verdictMessageRow(VIEWER_ALERT_ID, {
				content: raw,
				parsed: null,
				context_json: null
			})
		]
	}));

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await expect(panel.getByTestId('alert-ai-unparsed')).toHaveText('模型未按结构化格式返回');
	const viewerHint = panel.getByTestId('alert-ai-unparsed-hint');
	await expect(viewerHint).toContainText('未按约定 JSON 结构或字段返回');
	await expect(viewerHint).toContainText('finish_reason');
	await expect(viewerHint).toContainText('请由分析员或管理员重新研判');
	await expect(viewerHint).not.toContainText('可点击「重新研判」');
	await expect(viewerHint).toContainText('max_output_tokens');
	await expect(panel.getByTestId('alert-ai-thinking')).toContainText('模型思考过程');
	const rawText = await panel.getByTestId('alert-ai-raw-body').textContent();
	expect(rawText).toContain('\n  "summary": "<b>不是 HTML</b>",');
	expect(rawText).toContain('\n  "confidence": 70');
	await expect(panel.getByTestId('alert-ai-verdict').locator('b')).toHaveCount(0);
	await expect(panel).toContainText('模型返回内容（已格式化 JSON）');
	await expect(panel.getByTestId('alert-ai-context')).toHaveCount(0);
	for (const name of ['AI 研判', '重新研判', '发送', '清空']) {
		await expect(panel.getByRole('button', { name, exact: true })).toHaveCount(0);
	}
	await expect(panel.locator('textarea')).toHaveCount(0);
});

test('first analyze error is readable and can be retried successfully', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	let analyzeCalls = 0;
	await page.route(aiPath(ANALYST_ALERT_ID), async (route) => {
		if (route.request().method() !== 'GET') {
			await route.continue();
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alert_id: ANALYST_ALERT_ID,
				available: true,
				verdict: null,
				messages: []
			})
		});
	});
	const payload = analyzePayload(ANALYST_ALERT_ID, '重试后成功');
	await page.route(aiPath(ANALYST_ALERT_ID, '/analyze'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		analyzeCalls += 1;
		if (analyzeCalls === 1) {
			await route.fulfill({
				status: 503,
				contentType: 'application/json',
				body: JSON.stringify({
					error: { code: 'unavailable', message: 'AI 服务繁忙，请稍后重试', field: null }
				})
			});
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	await panel.getByRole('button', { name: 'AI 研判', exact: true }).click();
	const errorBox = panel.locator('[role="alert"]').filter({ hasText: 'AI 研判失败' });
	await expect(errorBox).toContainText('AI 服务繁忙，请稍后重试');
	await errorBox.getByRole('button', { name: '重试', exact: true }).click();
	await expect(panel.getByTestId('alert-ai-verdict-badge')).toHaveText('真实入侵');
	await expect(panel.getByTestId('alert-ai-summary')).toContainText('重试后成功');
	expect(analyzeCalls).toBe(2);
});

test('follow-up SSE error is shown and the same question can be retried', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	await setThreadRoute(page, ANALYST_ALERT_ID, () => ({
		alert_id: ANALYST_ALERT_ID,
		available: true,
		verdict: savedVerdictEntry(ANALYST_ALERT_ID),
		messages: [verdictMessageRow(ANALYST_ALERT_ID)]
	}));
	const questions: string[] = [];
	await page.route(aiPath(ANALYST_ALERT_ID, '/messages'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		const body = route.request().postDataJSON() as { question?: string };
		questions.push(body.question ?? '');
		if (questions.length === 1) {
			const bodyText =
				sseEvent('delta', { text: '部分回答' }) +
				sseEvent('error', {
					error: {
						code: 'unavailable',
						message: 'AI 服务暂时不可用（上游 500）',
						field: null
					}
				});
			await route.fulfill({
				status: 200,
				headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' },
				body: bodyText
			});
			return;
		}
		const bodyText =
			sseEvent('delta', { text: '重试成功' }) +
			sseEvent('done', {
				message: doneAnswerMessage(ANALYST_ALERT_ID, '重试成功', 3, 'answer-retry')
			});
		await route.fulfill({
			status: 200,
			headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' },
			body: bodyText
		});
	});

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const panel = drawer.getByTestId('alert-ai-section');
	const input = panel.locator('#alert-ai-question');
	await input.fill('为什么？');
	await input.press('Enter');
	const errorBox = panel.locator('[role="alert"]').filter({ hasText: '追问失败' });
	await expect(errorBox).toContainText('AI 服务暂时不可用（上游 500）');
	await expect(panel.getByTestId('alert-ai-streaming-answer')).toContainText('部分回答');
	await errorBox.getByRole('button', { name: '重试', exact: true }).click();
	await expect(panel.getByTestId('alert-ai-answer')).toContainText('重试成功');
	await expect(panel.locator('[role="alert"]').filter({ hasText: '追问失败' })).toHaveCount(0);
	expect(questions).toEqual(['为什么？', '为什么？']);
});

test('closing the drawer aborts an in-flight analyze and never writes it into the next alert', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	let oldAnalyzeCalls = 0;
	let newAnalyzeCalls = 0;
	let releaseOldAnalyze!: () => void;
	const oldAnalyzeGate = new Promise<void>((resolve) => {
		releaseOldAnalyze = resolve;
	});
	let oldRouteFinished!: () => void;
	const oldRouteDone = new Promise<void>((resolve) => {
		oldRouteFinished = resolve;
	});
	const oldId = VIEWER_ALERT_ID;
	const newId = ANALYST_ALERT_ID;
	const oldPayload = analyzePayload(oldId, '旧告警的慢响应', 'old-verdict');
	await setThreadRoute(page, oldId, () => ({
		alert_id: oldId,
		available: true,
		verdict: null,
		messages: []
	}));
	await setThreadRoute(page, newId, () => ({
		alert_id: newId,
		available: true,
		verdict: null,
		messages: []
	}));
	const oldAnalyzeFailed = page.waitForEvent('requestfailed', {
		predicate: (request) =>
			request.method() === 'POST' &&
			new URL(request.url()).pathname === `/api/v1/alerts/${oldId}/ai/analyze`
	});
	await page.route(aiPath(oldId, '/analyze'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		oldAnalyzeCalls += 1;
		await oldAnalyzeGate;
		try {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(oldPayload)
			});
		} catch {
			// The browser already aborted this request when the drawer closed.
		} finally {
			oldRouteFinished();
		}
	});
	await page.route(aiPath(newId, '/analyze'), async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		newAnalyzeCalls += 1;
		await route.continue();
	});

	const oldDrawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(oldDrawer, '处置与 AI');
	const oldPanel = oldDrawer.getByTestId('alert-ai-section');
	await oldPanel.getByRole('button', { name: 'AI 研判', exact: true }).click();
	await expect(oldPanel.getByRole('button', { name: '研判中…', exact: true })).toBeDisabled();
	await expect.poll(() => oldAnalyzeCalls).toBe(1);
	await oldDrawer.getByRole('button', { name: '关闭', exact: true }).click();

	const failedRequest = await oldAnalyzeFailed;
	expect(failedRequest.failure()?.errorText ?? '').toMatch(/abort/i);
	releaseOldAnalyze();
	await oldRouteDone;

	const newDrawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(newDrawer, '处置与 AI');
	const newPanel = newDrawer.getByTestId('alert-ai-section');
	await expect(newPanel).toBeVisible();
	await expect(newPanel.getByTestId('alert-ai-verdict')).toHaveCount(0);
	await expect(newPanel.getByRole('button', { name: 'AI 研判', exact: true })).toBeEnabled();
	await expect(newDrawer).not.toContainText('旧告警的慢响应');
	expect(oldAnalyzeCalls).toBe(1);
	expect(newAnalyzeCalls).toBe(0);
});

test('admin sees the unconfigured hint and configured AI API key state without leaking the mask', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	await page.route(aiPath(VIEWER_ALERT_ID), async (route) => {
		if (route.request().method() !== 'GET') {
			await route.continue();
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alert_id: VIEWER_ALERT_ID,
				available: false,
				verdict: null,
				messages: []
			})
		});
	});

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const unconfigured = drawer.getByTestId('alert-ai-unconfigured');
	await expect(unconfigured).toBeVisible();
	await expect(unconfigured).toContainText('尚未配置 AI 研判');
	await expect(unconfigured.getByRole('link', { name: '前往设置' })).toHaveAttribute(
		'href',
		/\/settings$/
	);
	await expect(drawer.getByTestId('alert-ai-section')).toHaveCount(0);
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();

	const patchBodies: Record<string, unknown>[] = [];
	let settingsBody: Record<string, unknown> | null = null;
	let currentVersion = 0;
	let aiKeyConfigured = true;
	let pendingAiKey: unknown = undefined;
	let applyCalls = 0;
	await page.route(/\/api\/v1\/settings(?:\?.*)?$/, async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (pathname !== '/api/v1/settings') {
			await route.continue();
			return;
		}
		if (request.method() === 'GET') {
			if (!settingsBody) {
				const response = await route.fetch();
				const body = (await response.json()) as Record<string, unknown>;
				const applied = typeof body.applied_version === 'number' ? body.applied_version : 0;
				const lastApply = body.last_apply as Record<string, unknown> | null | undefined;
				const lastVersion =
					lastApply && typeof lastApply.version === 'number' ? lastApply.version : 0;
				currentVersion = Math.max(applied, lastVersion);
				settingsBody = {
					...body,
					ai_api_key: '***',
					ai_api_key_configured: true,
					applied_version: currentVersion
				};
			} else {
				settingsBody.ai_api_key = aiKeyConfigured ? '***' : '';
				settingsBody.ai_api_key_configured = aiKeyConfigured;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(settingsBody)
			});
			return;
		}
		if (request.method() === 'PATCH') {
			const patch = request.postDataJSON() as Record<string, unknown>;
			patchBodies.push(patch);
			if (Object.hasOwn(patch, 'ai_api_key')) pendingAiKey = patch.ai_api_key;
			if (settingsBody) {
				for (const [key, value] of Object.entries(patch)) {
					if (key === 'ai_api_key' || key.startsWith('rule_source_auth_keys.')) continue;
					settingsBody[key] = value;
				}
				settingsBody.ai_api_key = aiKeyConfigured ? '***' : '';
				settingsBody.ai_api_key_configured = aiKeyConfigured;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(settingsBody)
			});
			return;
		}
		await route.continue();
	});
	await page.route(/\/api\/v1\/settings\/apply(?:\?.*)?$/, async (route) => {
		if (route.request().method() !== 'POST') {
			await route.continue();
			return;
		}
		applyCalls += 1;
		if (pendingAiKey === '') aiKeyConfigured = false;
		else if (typeof pendingAiKey === 'string' && pendingAiKey !== '') aiKeyConfigured = true;
		pendingAiKey = undefined;
		currentVersion += 1;
		if (settingsBody) {
			settingsBody = {
				...settingsBody,
				ai_api_key: aiKeyConfigured ? '***' : '',
				ai_api_key_configured: aiKeyConfigured,
				applied_version: currentVersion,
				last_apply: {
					version: currentVersion,
					status: 'applied',
					message: 'configuration applied',
					files: [],
					at: new Date().toISOString()
				}
			};
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				applied_runtime: [],
				drift: false,
				drift_files: [],
				files: [],
				message: 'configuration applied',
				needs_restart: []
			})
		});
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'AI 研判');
	const panel = page.locator('[role="tabpanel"][aria-label="AI 研判"]');
	await expect(panel).toBeVisible();
	for (const testId of [
		'setting-ai-enabled',
		'setting-ai-base-url',
		'setting-ai-model',
		'setting-ai-timeout-secs',
		'setting-ai-max-output-tokens',
		'setting-ai-api-key'
	]) {
		await expect(panel.getByTestId(testId)).toBeVisible();
	}
	await expect(panel).toContainText('调用会按模型服务计费');
	const keyField = panel.getByTestId('setting-ai-api-key');
	await expect(keyField).toContainText('已配置 API 密钥');
	const radios = keyField.getByRole('radio');
	await expect(radios.nth(0)).toBeChecked();
	await expect(radios.nth(2)).toBeEnabled();
	await radios.nth(1).check();
	const keyInput = keyField.locator('input[type="password"]');
	await expect(keyInput).toBeVisible();
	await expect(keyInput).toHaveValue('');
	await radios.nth(0).check();
	await expect(keyInput).toHaveCount(0);

	// Clear the configured key: the PATCH must send an empty string, never the mask.
	await radios.nth(2).check();
	await expect(keyField).toContainText('将清除已保存的 AI API 密钥');
	await saveAll(page);
	expect(applyCalls).toBe(1);
	expect(patchBodies).toHaveLength(1);
	const clearPatch = patchBodies[0]!;
	expect(clearPatch).toEqual({ ai_api_key: '' });
	expect(JSON.stringify(clearPatch)).not.toContain('***');
	expect(Object.keys(clearPatch)).toEqual(['ai_api_key']);

	// Reload the settings page to verify the updated configured state from the server.
	await page.goto(`${base}/settings`);
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'AI 研判');
	const updatedKeyField = page.getByTestId('setting-ai-api-key');
	await expect(updatedKeyField).toContainText('未配置 API 密钥');
	await expect(updatedKeyField.getByRole('radio').nth(0)).toBeChecked();
	await expect(updatedKeyField.getByRole('radio').nth(2)).toBeDisabled();
	await expect(updatedKeyField.locator('input[type="password"]')).toHaveCount(0);
	const keyInputValues = await updatedKeyField
		.locator('input')
		.evaluateAll((inputs) => inputs.map((input) => (input as HTMLInputElement).value));
	expect(keyInputValues).not.toContain('***');
});
