import { afterEach, describe, expect, it, vi } from 'vitest';

import { ApiError, clearCsrfToken, setCsrfToken } from '../api/client';
import {
	AI_INVALID_RESPONSE_MESSAGE,
	AI_VERDICT_UNPARSED_NOTICE,
	MAX_JSON_NESTING_DEPTH,
	MAX_VERDICT_SCAN_BYTES,
	aiConfidenceBarClass,
	aiConfidencePercent,
	aiErrorMessage,
	aiVerdictMeta,
	analyzeAlertAi,
	askAlertAi,
	clearAlertAi,
	createSseParser,
	formatAiConfidence,
	formatAiTimestamp,
	formatContextJson,
	formatVerdictRaw,
	getAlertAi,
	normalizeAiVerdict,
	parseAiErrorEnvelope,
	parseAiStreamEvent,
	parseAlertAiAnalyzeResponse,
	parseAlertAiThreadResponse,
	sortAiMessages,
	validateAiQuestion,
	verdictContextText,
	type AlertAiMessage,
	type AlertAiRequestOptions
} from './ai';

const baseUrl = 'http://sentinel.test';
const alertId = '9007199254740993';

function requestOptions(
	fetchMock: (request: Request) => Promise<Response>,
	extra: Partial<AlertAiRequestOptions> = {}
): AlertAiRequestOptions {
	return {
		baseUrl,
		fetch: fetchMock,
		getOrigin: () => baseUrl,
		...extra
	};
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function envelopeResponse(status: number, code: string, message: string, field?: string): Response {
	return jsonResponse({ error: { code, message, field: field ?? null } }, status);
}

function streamResponse(chunks: Uint8Array[], status = 200): Response {
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			for (const chunk of chunks) controller.enqueue(chunk);
			controller.close();
		}
	});
	return new Response(stream, {
		status,
		headers: { 'content-type': 'text/event-stream' }
	});
}

function requestAt(fetchMock: ReturnType<typeof vi.fn>, index = 0): Request {
	return fetchMock.mock.calls[index]?.[0] as Request;
}

function encode(text: string): Uint8Array {
	return new TextEncoder().encode(text);
}

afterEach(() => {
	clearCsrfToken();
});

describe('SSE frame parser', () => {
	it('parses LF, CRLF and CR events with comments and blank lines', () => {
		const parser = createSseParser();
		const events = parser.push(
			': keep-alive\n\n' +
				'event: delta\r\ndata: {"text":"一"}\r\n\r\n' +
				'event: delta\rdata: {"text":"二"}\r\r' +
				'event: done\ndata: {"message":{"id":"m1"}}\n\n'
		);
		expect(events).toEqual([
			{ event: 'delta', data: '{"text":"一"}' },
			{ event: 'delta', data: '{"text":"二"}' },
			{ event: 'done', data: '{"message":{"id":"m1"}}' }
		]);
	});

	it('handles CRLF and multi-line data split across arbitrary chunk boundaries', () => {
		const parser = createSseParser();
		const wire =
			'event: delta\r\ndata: {"te\r\ndata: xt":"跨块"}\r\n\r\n' +
			'event: done\rdata: {"message":{"id":"m2"}}\r\r';
		const events = [];
		for (const char of wire) {
			events.push(...parser.push(char));
		}
		events.push(...parser.flush());
		expect(events).toEqual([
			{ event: 'delta', data: '{"te\nxt":"跨块"}' },
			{ event: 'done', data: '{"message":{"id":"m2"}}' }
		]);
	});

	it('flushes a final event that lacks a trailing blank line', () => {
		const parser = createSseParser();
		expect(parser.push('event: delta\ndata: {"text":"尾巴"}')).toEqual([]);
		expect(parser.flush()).toEqual([{ event: 'delta', data: '{"text":"尾巴"}' }]);
	});

	it('ignores comments, unknown fields and empty events', () => {
		const parser = createSseParser();
		expect(
			parser.push(': ping\nid: 7\nretry: 1000\n\nevent: delta\n\n')
		).toEqual([]);
		expect(parser.flush()).toEqual([]);
	});
});

describe('AI stream event decoding', () => {
	it('decodes delta, done and error events', () => {
		expect(
			parseAiStreamEvent({ event: 'delta', data: '{"text":"你好"}' })
		).toEqual({ type: 'delta', text: '你好' });

		const message: AlertAiMessage = {
			id: 'm1',
			alert_id: alertId,
			seq: 2,
			kind: 'answer',
			content: '回答',
			context_json: null,
			model: 'gpt-test',
			actor_id: null,
			actor_name: null,
			complete: true,
			created_at: '2026-12-16T03:00:00Z'
		};
		expect(
			parseAiStreamEvent({ event: 'done', data: JSON.stringify({ message }) })
		).toEqual({ type: 'done', message });

		const parsedError = parseAiStreamEvent({
			event: 'error',
			data: JSON.stringify({
				error: { code: 'unavailable', message: 'AI 服务响应超时', field: null }
			})
		});
		expect(parsedError?.type).toBe('error');
		if (parsedError?.type === 'error') {
			expect(parsedError.error).toBeInstanceOf(ApiError);
			expect(parsedError.error.code).toBe('unavailable');
			expect(aiErrorMessage(parsedError.error)).toContain('AI 服务响应超时');
		}
	});

	it('ignores malformed non-error frames and converts invalid done/error frames into readable errors', () => {
		expect(parseAiStreamEvent({ event: 'delta', data: 'not json' })).toBeNull();
		expect(parseAiStreamEvent({ event: 'message', data: '{}' })).toBeNull();
		for (const data of [
			'{"message":null}',
			'{"message":{}}',
			'{"message":{"id":"m1","kind":"answer"}}',
			'not json'
		]) {
			const invalidDone = parseAiStreamEvent({ event: 'done', data });
			expect(invalidDone?.type, data).toBe('error');
			if (invalidDone?.type === 'error') {
				expect(aiErrorMessage(invalidDone.error)).toContain('无法解析');
			}
		}
		const broken = parseAiStreamEvent({ event: 'error', data: 'oops' });
		expect(broken?.type).toBe('error');
		if (broken?.type === 'error') {
			expect(aiErrorMessage(broken.error)).toContain('无法解析');
		}
	});

	it('parses standard error envelopes from strings and inferred statuses', () => {
		const fromString = parseAiErrorEnvelope(
			'{"error":{"code":"conflict","message":"该告警正在研判中，请稍后重试","field":null}}'
		);
		expect(fromString?.status).toBe(409);
		expect(fromString?.code).toBe('conflict');
		expect(fromString?.field).toBeUndefined();
		expect(parseAiErrorEnvelope('not json')).toBeNull();
		expect(parseAiErrorEnvelope({ error: 'nope' })).toBeNull();
		const withField = parseAiErrorEnvelope(
			{ error: { code: 'invalid_argument', message: 'bad', field: 'question' } },
			400
		);
		expect(withField?.field).toBe('question');
	});

	it('never exposes the unparsed notice without the exact wording', () => {
		expect(AI_VERDICT_UNPARSED_NOTICE).toBe('模型未按结构化格式返回');
	});
});

describe('AI endpoint wrappers', () => {
	it('GET /ai forwards scope query parameters and returns the thread', async () => {
		const body = { alert_id: alertId, available: true, verdict: null, messages: [] };
		const fetchMock = vi.fn(async () => jsonResponse(body));
		const result = await getAlertAi(
			alertId,
			{ sensor_id: 'sensor-1', from: '2026-12-16T00:00:00Z', to: '2026-12-17T00:00:00Z' },
			requestOptions(fetchMock)
		);
		expect(result).toEqual(body);
		const request = requestAt(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe(`/api/v1/alerts/${alertId}/ai`);
		expect(url.searchParams.get('sensor_id')).toBe('sensor-1');
		expect(url.searchParams.get('from')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-17T00:00:00Z');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('omits blank scope values from the query string', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({ alert_id: alertId, available: false, verdict: null, messages: [] })
		);
		await getAlertAi(alertId, { sensor_id: '', from: '', to: '' }, requestOptions(fetchMock));
		const request = requestAt(fetchMock);
		expect(new URL(request.url).search).toBe('');
	});

	it('POST /analyze and DELETE /ai send CSRF headers on same-origin writes', async () => {
		setCsrfToken('csrf-token');
		const analyzeBody = {
			verdict: null,
			raw: 'text',
			message: {
				id: 'm1',
				alert_id: alertId,
				seq: 1,
				kind: 'verdict',
				content: 'text',
				context_json: { alert: {} },
				model: 'gpt-test',
				actor_id: null,
				actor_name: 'analyst',
				complete: true,
				created_at: '2026-12-16T03:00:00Z'
			},
			context: { alert: {} }
		};
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(analyzeBody))
			.mockResolvedValueOnce(jsonResponse({ deleted: 2 }));
		const options = requestOptions(fetchMock);

		await expect(
			analyzeAlertAi(alertId, { sensor_id: 'sensor-a' }, options)
		).resolves.toEqual(analyzeBody);
		const analyzeRequest = requestAt(fetchMock, 0);
		expect(analyzeRequest.method).toBe('POST');
		const analyzeUrl = new URL(analyzeRequest.url);
		expect(analyzeUrl.pathname).toBe(`/api/v1/alerts/${alertId}/ai/analyze`);
		expect(analyzeUrl.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(analyzeRequest.headers.get('x-csrf-token')).toBe('csrf-token');

		await expect(clearAlertAi(alertId, { sensor_id: 'sensor-a' }, options)).resolves.toEqual({
			deleted: 2
		});
		const deleteRequest = requestAt(fetchMock, 1);
		expect(deleteRequest.method).toBe('DELETE');
		expect(new URL(deleteRequest.url).pathname).toBe(`/api/v1/alerts/${alertId}/ai`);
		expect(deleteRequest.headers.get('x-csrf-token')).toBe('csrf-token');
	});

	it('validates GET thread and analyze payloads instead of throwing TypeErrors', async () => {
		const threadBody = {
			alert_id: alertId,
			available: true,
			verdict: {
				message_id: 'verdict-1',
				parsed: { verdict: 'uncertain', confidence: 50, summary: 's', reasons: [], suggested_action: '', missing_context: [] },
				raw: '{}',
				model: 'gpt-test',
				created_at: '2026-12-16T03:00:00Z'
			},
			messages: [
				{
					id: 'verdict-1',
					alert_id: alertId,
					seq: 1,
					kind: 'verdict',
					content: '{}',
					context_json: { alert: { alert_id: alertId } },
					model: 'gpt-test',
					actor_id: 'u1',
					actor_name: 'analyst',
					complete: true,
					created_at: '2026-12-16T03:00:00Z'
				}
			]
		};
		const parsed = parseAlertAiThreadResponse(threadBody);
		expect(parsed.verdict?.message_id).toBe('verdict-1');
		expect(parsed.messages[0]?.context_json).toEqual({ alert: { alert_id: alertId } });

		for (const invalid of [
			null,
			{ alert_id: alertId, available: true },
			{ alert_id: alertId, available: true, messages: ['bad'], verdict: null },
			{ alert_id: alertId, available: 'yes', messages: [], verdict: null },
			{ alert_id: alertId, available: true, messages: [], verdict: { message_id: 1 } }
		]) {
			expect(() => parseAlertAiThreadResponse(invalid)).toThrowError(AI_INVALID_RESPONSE_MESSAGE);
		}
		const validMessage = threadBody.messages[0]!;
		for (const invalid of [
			null,
			{ raw: 'x', message: validMessage, context: null },
			{ verdict: 'bad', raw: 'x', message: validMessage, context: null },
			{ verdict: null, raw: 'x', message: null, context: null },
			{ verdict: null, raw: 'x', message: { ...validMessage, id: 1 }, context: null },
			{ verdict: null, raw: 'x', message: { ...validMessage, complete: 'yes' }, context: null }
		]) {
			expect(() => parseAlertAiAnalyzeResponse(invalid)).toThrowError(AI_INVALID_RESPONSE_MESSAGE);
		}
		const invalidFetch = vi.fn(async () => jsonResponse({ alert_id: alertId, available: true }));
		await expect(getAlertAi(alertId, {}, requestOptions(invalidFetch))).rejects.toMatchObject({
			code: 'unavailable',
			detail: AI_INVALID_RESPONSE_MESSAGE
		});
		try {
			await getAlertAi(alertId, {}, requestOptions(invalidFetch));
		} catch (error) {
			expect(aiErrorMessage(error)).toBe(AI_INVALID_RESPONSE_MESSAGE);
		}
	});

	it('rethrows AbortError from response.json instead of reporting a parse failure', async () => {
		const response = {
			ok: true,
			status: 200,
			json: async () => {
				throw new DOMException('aborted', 'AbortError');
			}
		} as unknown as Response;
		const fetchMock = vi.fn(async () => response);
		await expect(getAlertAi(alertId, {}, requestOptions(fetchMock))).rejects.toMatchObject({
			name: 'AbortError'
		});
	});

	it('reads non-2xx JSON error envelopes into ApiError with Chinese messages', async () => {
		const fetchMock = vi.fn(async () =>
			envelopeResponse(503, 'unavailable', 'AI 服务繁忙，请稍后重试')
		);
		await expect(
			analyzeAlertAi(alertId, {}, requestOptions(fetchMock))
		).rejects.toMatchObject({
			status: 503,
			code: 'unavailable',
			detail: 'AI 服务繁忙，请稍后重试'
		});
		try {
			await analyzeAlertAi(alertId, {}, requestOptions(fetchMock));
		} catch (error) {
			expect(aiErrorMessage(error)).toBe('AI 服务繁忙，请稍后重试');
		}
	});

	it('maps server validation and permission failures to readable Chinese', () => {
		expect(
			aiErrorMessage(
				new ApiError(400, 'invalid_argument', 'question must be 1 to 4000 characters after trimming', {
					field: 'question'
				})
			)
		).toContain('4000');
		expect(
			aiErrorMessage(new ApiError(409, 'conflict', '该告警正在研判中，请稍后重试'))
		).toBe('该告警正在研判中，请稍后重试');
		expect(
			aiErrorMessage(new ApiError(409, 'conflict', '该告警尚未完成首次 AI 研判，请先执行研判'))
		).toBe('该告警尚未完成首次 AI 研判，请先执行研判');
		expect(aiErrorMessage(new ApiError(404, 'not_found', 'missing'))).toContain('查询窗口');
		expect(aiErrorMessage(new ApiError(403, 'forbidden', 'role viewer'))).toContain('无权');
		expect(aiErrorMessage(new ApiError(403, 'csrf_failed', 'bad token'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(aiErrorMessage(new ApiError(401, 'unauthorized', 'login'))).toBe(
			'登录状态已失效，请重新登录'
		);
		expect(
			aiErrorMessage(new ApiError(503, 'unavailable', 'AI 服务响应超时'))
		).toBe('AI 服务响应超时');
		expect(
			aiErrorMessage(new ApiError(503, 'unavailable', 'AI 服务暂时不可用（上游 500）'))
		).toBe('AI 服务暂时不可用（上游 500）');
		expect(
			aiErrorMessage(new ApiError(503, 'unavailable', 'AI 服务认证失败（上游 401），请管理员检查 AI 配置'))
		).toContain('认证失败');
		expect(aiErrorMessage(new ApiError(500, 'internal', 'internal server error'))).toBe(
			'AI 请求处理失败，请稍后重试'
		);
		expect(aiErrorMessage(new Error('network down'))).toContain('无法连接 AI 服务');
		expect(aiErrorMessage(new DOMException('aborted', 'AbortError'))).toBe('请求已取消');
	});
});

describe('askAlertAi streaming', () => {
	const doneMessage: AlertAiMessage = {
		id: 'answer-1',
		alert_id: alertId,
		seq: 3,
		kind: 'answer',
		content: '第一段第二段',
		model: 'gpt-test',
		actor_id: null,
		actor_name: null,
		complete: true,
		created_at: '2026-12-16T03:10:00Z'
	};

	it('streams delta events split across chunks, CRLF and UTF-8 byte boundaries', async () => {
		setCsrfToken('csrf-token');
		const wire =
			': keep-alive\r\n\r\n' +
			'event: delta\r\ndata: {"text":"第一段"}\r\n\r\n' +
			'event: delta\ndata: {"text":"第二段"}\n\n' +
			`event: done\ndata: ${JSON.stringify({ message: doneMessage })}\n\n`;
		const bytes = encode(wire);
		// Split inside a multi-byte Chinese character and between CR and LF.
		const crlfIndex = new TextDecoder().decode(bytes).indexOf('\r\n');
		const firstBreak = crlfIndex + 1;
		const chineseStart = new TextDecoder().decode(bytes).indexOf('第');
		const chineseByteStart = encode(new TextDecoder().decode(bytes).slice(0, chineseStart)).length;
		const chunks = [
			bytes.slice(0, firstBreak),
			bytes.slice(firstBreak, chineseByteStart + 2),
			bytes.slice(chineseByteStart + 2, bytes.length - 3),
			bytes.slice(bytes.length - 3)
		];
		const fetchMock = vi.fn(async () => streamResponse(chunks));
		const deltas: string[] = [];
		const final = await askAlertAi(
			alertId,
			'为什么？',
			{ sensor_id: 'sensor-1' },
			{
				...requestOptions(fetchMock),
				onDelta: (text) => deltas.push(text)
			}
		);
		expect(deltas).toEqual(['第一段', '第二段']);
		expect(final).toEqual(doneMessage);
		const request = requestAt(fetchMock);
		expect(request.method).toBe('POST');
		const url = new URL(request.url);
		expect(url.pathname).toBe(`/api/v1/alerts/${alertId}/ai/messages`);
		expect(url.searchParams.get('sensor_id')).toBe('sensor-1');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(request.headers.get('accept')).toBe('text/event-stream');
		expect(await request.json()).toEqual({ question: '为什么？' });
	});

	it('surfaces an SSE error event as a readable Chinese ApiError', async () => {
		const wire =
			'event: delta\ndata: {"text":"部分回答"}\n\n' +
			'event: error\ndata: {"error":{"code":"unavailable","message":"AI 服务暂时不可用（上游 500）","field":null}}\n\n';
		const fetchMock = vi.fn(async () => streamResponse([encode(wire)]));
		const deltas: string[] = [];
		await expect(
			askAlertAi(alertId, '继续', {}, {
				...requestOptions(fetchMock),
				onDelta: (text) => deltas.push(text)
			})
		).rejects.toMatchObject({
			code: 'unavailable',
			detail: 'AI 服务暂时不可用（上游 500）'
		});
		expect(deltas).toEqual(['部分回答']);
	});

	it('turns a non-2xx response into ApiError using its JSON envelope', async () => {
		const fetchMock = vi.fn(async () =>
			envelopeResponse(409, 'conflict', '该告警尚未完成首次 AI 研判，请先执行研判')
		);
		await expect(
			askAlertAi(alertId, '问题', {}, requestOptions(fetchMock))
		).rejects.toMatchObject({
			status: 409,
			code: 'conflict'
		});
		try {
			await askAlertAi(alertId, '问题', {}, requestOptions(fetchMock));
		} catch (error) {
			expect(aiErrorMessage(error)).toBe('该告警尚未完成首次 AI 研判，请先执行研判');
		}
	});

	it('treats a stream that ends before done as an error', async () => {
		const fetchMock = vi.fn(async () =>
			streamResponse([encode('event: delta\ndata: {"text":"半截"}\n\n')])
		);
		await expect(
			askAlertAi(alertId, '问题', {}, requestOptions(fetchMock))
		).rejects.toMatchObject({ code: 'unavailable' });
	});

	it('cancels the response body when a delta callback throws', async () => {
		let cancelled = false;
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(encode('event: delta\ndata: {"text":"第一"}\n\n'));
			},
			cancel() {
				cancelled = true;
			}
		});
		const fetchMock = vi.fn(
			async () =>
				new Response(stream, {
					status: 200,
					headers: { 'content-type': 'text/event-stream' }
				})
		);
		await expect(
			askAlertAi(alertId, '问题', {}, {
				...requestOptions(fetchMock),
				onDelta: () => {
					throw new Error('callback failed');
				}
			})
		).rejects.toThrow('callback failed');
		expect(cancelled).toBe(true);
	});

	it('cancels the response body when aborted during streaming', async () => {
		let cancelled = false;
		const controller = new AbortController();
		const stream = new ReadableStream<Uint8Array>({
			start(streamController) {
				streamController.enqueue(encode('event: delta\ndata: {"text":"第一"}\n\n'));
			},
			cancel() {
				cancelled = true;
			}
		});
		const fetchMock = vi.fn(
			async () =>
				new Response(stream, {
					status: 200,
					headers: { 'content-type': 'text/event-stream' }
				})
		);
		await expect(
			askAlertAi(alertId, '问题', {}, {
				...requestOptions(fetchMock),
				signal: controller.signal,
				onDelta: () => controller.abort()
			})
		).rejects.toMatchObject({ name: 'AbortError' });
		expect(cancelled).toBe(true);
	});

	it('honors an AbortSignal and forwards it to the underlying request', async () => {
		const controller = new AbortController();
		const fetchMock = vi.fn(
			(request: Request) =>
				new Promise<Response>((_resolve, reject) => {
					request.signal.addEventListener('abort', () => {
						reject(new DOMException('Aborted', 'AbortError'));
					});
				})
		);
		const pending = askAlertAi(alertId, '问题', {}, {
			...requestOptions(fetchMock),
			signal: controller.signal
		});
		await Promise.resolve();
		controller.abort();
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });

		const alreadyAborted = new AbortController();
		alreadyAborted.abort();
		const neverCalled = vi.fn();
		await expect(
			askAlertAi(alertId, '问题', {}, {
				...requestOptions(neverCalled),
				signal: alreadyAborted.signal
			})
		).rejects.toMatchObject({ name: 'AbortError' });
		expect(neverCalled).not.toHaveBeenCalled();
	});
});

describe('presentation helpers', () => {
	it('maps the three verdict values to labels and semantic colors', () => {
		expect(aiVerdictMeta('true_positive')).toEqual({
			label: '真实入侵',
			className: 'border-danger-line bg-danger-bg text-danger'
		});
		expect(aiVerdictMeta('false_positive')).toEqual({
			label: '误报',
			className: 'border-ok-line bg-ok-bg text-ok'
		});
		expect(aiVerdictMeta('uncertain')).toEqual({
			label: '不确定',
			className: 'border-warn-line bg-warn-bg text-warn'
		});
		expect(aiVerdictMeta('bogus').label).toBe('未知判定');
		expect(aiVerdictMeta(null).className).toContain('text-ink-3');
	});

	it('formats confidence and Beijing time', () => {
		expect(formatAiConfidence(92)).toBe('92%');
		expect(formatAiConfidence(100.4)).toBe('100%');
		expect(formatAiConfidence(-5)).toBe('0%');
		expect(formatAiConfidence(Number.NaN)).toBe('—');
		expect(formatAiConfidence(null)).toBe('—');
		expect(aiConfidencePercent(92)).toBe(92);
		expect(aiConfidencePercent(-5)).toBe(0);
		expect(aiConfidencePercent(null)).toBeNull();
		expect(aiConfidenceBarClass('true_positive')).toBe('bg-sev1-signal');
		expect(aiConfidenceBarClass('false_positive')).toBe('bg-ok');
		expect(aiConfidenceBarClass('uncertain')).toBe('bg-warn');
		expect(formatAiTimestamp('2026-12-16T03:04:05Z')).toBe('2026-12-16 11:04:05');
		expect(formatAiTimestamp('bad')).toBe('—');
	});

	it('pretty-prints context JSON and falls back to the raw string', () => {
		expect(formatContextJson({ alert: { alert_id: '1' } })).toBe(
			'{\n  "alert": {\n    "alert_id": "1"\n  }\n}'
		);
		expect(formatContextJson('{"b":2,"a":1}')).toBe('{\n  "b": 2,\n  "a": 1\n}');
		expect(formatContextJson('{truncated')).toBe('{truncated');
		expect(formatContextJson(null)).toBe('');
		expect(formatContextJson(undefined)).toBe('');
		expect(formatContextJson('')).toBe('');
	});

	it('normalizes verdict arrays and extracts persisted verdict context', () => {
		expect(normalizeAiVerdict(null)).toBeNull();
		expect(normalizeAiVerdict({ verdict: 1 })).toBeNull();
		const normalized = normalizeAiVerdict({
			verdict: 'uncertain',
			confidence: 42,
			summary: 's',
			suggested_action: 'a',
			reasons: 'not-an-array',
			missing_context: null
		});
		expect(normalized).toEqual({
			verdict: 'uncertain',
			confidence: 42,
			summary: 's',
			suggested_action: 'a',
			reasons: [],
			missing_context: []
		});
		const makeMessage = (
			id: string,
			seq: number,
			context: unknown
		): AlertAiMessage => ({
			id,
			alert_id: alertId,
			seq,
			kind: 'verdict',
			content: '{}',
			context_json: context,
			model: 'm',
			actor_id: null,
			actor_name: null,
			complete: true,
			created_at: '2026-12-16T03:00:00Z'
		});
		const messages = [
			makeMessage('v1', 1, { first: true }),
			makeMessage('v2', 2, { alert: { alert_id: alertId } }),
			{
				id: 'q1',
				alert_id: alertId,
				seq: 3,
				kind: 'question',
				content: 'q',
				context_json: null,
				model: null,
				actor_id: null,
				actor_name: 'analyst',
				complete: true,
				created_at: '2026-12-16T03:01:00Z'
			}
		];
		expect(verdictContextText(messages, 'v1')).toContain('"first": true');
		expect(verdictContextText(messages, 'missing')).toContain(
			`"alert_id": "${alertId}"`
		);
		expect(
			verdictContextText([makeMessage('v3', 4, null)], 'v3')
		).toBeNull();
		expect(verdictContextText([], null)).toBeNull();
	});

	it('sorts conversation messages by ascending seq without mutating input', () => {
		const make = (seq: number): AlertAiMessage => ({
			id: `m-${seq}`,
			alert_id: alertId,
			seq,
			kind: 'answer',
			content: String(seq),
			complete: true,
			created_at: '2026-12-16T03:00:00Z'
		});
		const input = [make(3), make(1), make(2)];
		expect(sortAiMessages(input).map((item) => item.seq)).toEqual([1, 2, 3]);
		expect(input.map((item) => item.seq)).toEqual([3, 1, 2]);
	});

	it('validates follow-up questions against the 1..=4000 char limit', () => {
		expect(validateAiQuestion('')).toContain('请输入');
		expect(validateAiQuestion('   ')).toContain('请输入');
		expect(validateAiQuestion('字'.repeat(4000))).toBeNull();
		expect(validateAiQuestion('  ' + '字'.repeat(4000) + '  ')).toBeNull();
		expect(validateAiQuestion('字'.repeat(4001))).toContain('4000');
	});
});

describe('formatVerdictRaw', () => {
	it('pretty-prints a single-line JSON object', () => {
		const result = formatVerdictRaw('{"verdict":"true_positive","confidence":92,"reasons":["a","b"]}');
		expect(result).toEqual({
			body: '{\n  "verdict": "true_positive",\n  "confidence": 92,\n  "reasons": [\n    "a",\n    "b"\n  ]\n}',
			thinking: null,
			hasThinking: false,
			isJson: true,
			formatted: true
		});
	});

	it('finds JSON inside fences and surrounding prose, preserving the prose', () => {
		const fenced = formatVerdictRaw(
			'研判说明：\n```json\n{"verdict":"uncertain","confidence":55}\n```\n请核查。'
		);
		expect(fenced.isJson).toBe(true);
		expect(fenced.formatted).toBe(true);
		expect(fenced.thinking).toBeNull();
		expect(fenced.body).toBe(
			'研判说明：\n\n{\n  "verdict": "uncertain",\n  "confidence": 55\n}\n\n请核查。'
		);
		expect(fenced.body).not.toContain('```');

		const prose = formatVerdictRaw('注意：{"a":1} 结束');
		expect(prose.isJson).toBe(true);
		expect(prose.body).toBe('注意：\n\n{\n  "a": 1\n}\n\n结束');
	});

	it('keeps the original text when JSON parsing fails or would need loose repair', () => {
		const invalidFence = '```json\n{"verdict":"uncertain",\n```';
		const fenced = formatVerdictRaw(invalidFence);
		expect(fenced.isJson).toBe(false);
		expect(fenced.formatted).toBe(false);
		expect(fenced.body).toBe(invalidFence);

		const trailingComma = '{"verdict":"uncertain",}';
		const loose = formatVerdictRaw(trailingComma);
		expect(loose.isJson).toBe(false);
		expect(loose.formatted).toBe(false);
		expect(loose.body).toBe(trailingComma);

		const plain = '<b>not html</b> 模型原始输出';
		const raw = formatVerdictRaw(plain);
		expect(raw).toEqual({
			body: plain,
			thinking: null,
			hasThinking: false,
			isJson: false,
			formatted: false
		});
	});

	it('separates paired think blocks and merges multiple thinking sections', () => {
		const single = formatVerdictRaw(
			'<think>先分析规则命中与资产重要性</think>\n\n{"verdict":"true_positive"}'
		);
		expect(single.thinking).toBe('先分析规则命中与资产重要性');
		expect(single.hasThinking).toBe(true);
		expect(single.body).toBe('{\n  "verdict": "true_positive"\n}');
		expect(single.isJson).toBe(true);

		const multiple = formatVerdictRaw(
			'<think>第一段</think>\n正文\n<think>第二段</think>\n{"a":1}'
		);
		expect(multiple.thinking).toBe('第一段\n\n第二段');
		expect(multiple.hasThinking).toBe(true);
		expect(multiple.body).toBe('正文\n\n{\n  "a": 1\n}');

		const onlyThinking = formatVerdictRaw('<think>只有思考内容</think>');
		expect(onlyThinking.thinking).toBe('只有思考内容');
		expect(onlyThinking.hasThinking).toBe(true);
		expect(onlyThinking.body).toBe('');
		expect(onlyThinking.isJson).toBe(false);
	});

	it('handles an unclosed think block without losing possible body content', () => {
		const withJson = formatVerdictRaw(
			'<think>仍在推理\n{"verdict":"uncertain","confidence":60}'
		);
		expect(withJson.thinking).toBe('仍在推理');
		expect(withJson.hasThinking).toBe(true);
		expect(withJson.body).toBe('{\n  "verdict": "uncertain",\n  "confidence": 60\n}');
		expect(withJson.isJson).toBe(true);

		const withoutJson = formatVerdictRaw('正文开头<think>未闭合的补充内容');
		expect(withoutJson.body).toBe('正文开头<think>未闭合的补充内容');
		expect(withoutJson.thinking).toBeNull();
		expect(withoutJson.hasThinking).toBe(false);
		expect(withoutJson.isJson).toBe(false);
	});

	it('respects JSON string boundaries when literal <think> text appears in JSON', () => {
		const pairedInside = formatVerdictRaw(
			'{"summary":"literal <think>x</think> text","confidence":30}'
		);
		expect(pairedInside.isJson).toBe(true);
		expect(pairedInside.formatted).toBe(true);
		expect(pairedInside.thinking).toBeNull();
		expect(pairedInside.hasThinking).toBe(false);
		expect(pairedInside.body).toContain('"summary": "literal <think>x</think> text",');
		expect(pairedInside.body).toContain('"confidence": 30');

		const unclosedInside = formatVerdictRaw('{"summary":"literal <think> tag","confidence":30}');
		expect(unclosedInside.isJson).toBe(true);
		expect(unclosedInside.thinking).toBeNull();
		expect(unclosedInside.body).toBe(
			'{\n  "summary": "literal <think> tag",\n  "confidence": 30\n}'
		);

		const escaped = JSON.stringify({
			summary: 'escaped " quote } and { brace <think>y</think> tail',
			confidence: 31
		});
		const withEscapes = formatVerdictRaw(escaped);
		expect(withEscapes.isJson).toBe(true);
		expect(withEscapes.thinking).toBeNull();
		expect(withEscapes.body).toBe(JSON.stringify(JSON.parse(escaped), null, 2));
		expect(withEscapes.body).toContain('<think>y</think>');
	});

	it('keeps draft JSON inside paired think sections before parsing the real JSON body', () => {
		const result = formatVerdictRaw(
			'<think>draft {"verdict":"maybe","confidence":10}</think>{"verdict":"true_positive","confidence":90}'
		);
		expect(result.thinking).toBe('draft {"verdict":"maybe","confidence":10}');
		expect(result.hasThinking).toBe(true);
		expect(result.isJson).toBe(true);
		expect(result.formatted).toBe(true);
		expect(result.body).toBe('{\n  "verdict": "true_positive",\n  "confidence": 90\n}');
	});

	it('bounds work on pathological braces, think tags and oversized input', () => {
		const braces = '{'.repeat(50_000);
		const braceResult = formatVerdictRaw(braces);
		expect(braceResult.body).toBe(braces);
		expect(braceResult.thinking).toBeNull();
		expect(braceResult.isJson).toBe(false);
		expect(braceResult.formatted).toBe(false);

		const invalidPairs = '{invalid}'.repeat(20_000);
		const pairResult = formatVerdictRaw(invalidPairs);
		expect(pairResult.body).toBe(invalidPairs);
		expect(pairResult.isJson).toBe(false);
		expect(pairResult.formatted).toBe(false);

		const thinkTags = '<think>'.repeat(10_000);
		const thinkResult = formatVerdictRaw(thinkTags);
		expect(thinkResult.body).toBe(thinkTags);
		expect(thinkResult.thinking).toBeNull();
		expect(thinkResult.isJson).toBe(false);

		const oversized = 'a'.repeat(MAX_VERDICT_SCAN_BYTES + 1);
		expect(formatVerdictRaw(oversized)).toEqual({
			body: oversized,
			thinking: null,
			hasThinking: false,
			isJson: false,
			formatted: false
		});

		const oversizedUtf8 = '中'.repeat(Math.floor(MAX_VERDICT_SCAN_BYTES / 3) + 1);
		const utf8Result = formatVerdictRaw(oversizedUtf8);
		expect(utf8Result.body).toBe(oversizedUtf8);
		expect(utf8Result.isJson).toBe(false);
	});

	it('keeps HTML-like text inert as plain output and handles empty/long input', () => {
		const htmlInJson = formatVerdictRaw('{"summary":"<b>不是 HTML</b>","confidence":30}');
		expect(htmlInJson.isJson).toBe(true);
		expect(htmlInJson.body).toContain('<b>不是 HTML</b>');
		expect(htmlInJson.body).toContain('\n  "summary": "<b>不是 HTML</b>",');

		for (const empty of ['', '   \n\t  ']) {
			expect(formatVerdictRaw(empty)).toEqual({
				body: '',
				thinking: null,
				hasThinking: false,
				isJson: false,
				formatted: false
			});
		}

		const longText = 'x'.repeat(100_000);
		const longRaw = formatVerdictRaw(longText);
		expect(longRaw.body).toBe(longText);
		expect(longRaw.isJson).toBe(false);

		const longJson = JSON.stringify({ summary: 'y'.repeat(12_000) });
		const longFormatted = formatVerdictRaw(longJson);
		expect(longFormatted.isJson).toBe(true);
		expect(longFormatted.formatted).toBe(true);
		expect(longFormatted.body).toContain('\n  "summary": "');
	});

	it('protects think-like literals in truncated, trailing-comma and array JSON', () => {
		const truncated = '{"summary":"literal <think>x</think> text","confidence":';
		const truncatedView = formatVerdictRaw(truncated);
		expect(truncatedView.body).toBe(truncated);
		expect(truncatedView.thinking).toBeNull();
		expect(truncatedView.hasThinking).toBe(false);
		expect(truncatedView.isJson).toBe(false);
		expect(truncatedView.formatted).toBe(false);

		const trailingComma = '{"summary":"literal <think>x</think>","confidence":30,}';
		const trailingView = formatVerdictRaw(trailingComma);
		expect(trailingView.body).toBe(trailingComma);
		expect(trailingView.thinking).toBeNull();
		expect(trailingView.hasThinking).toBe(false);
		expect(trailingView.isJson).toBe(false);

		const arrayRaw = '["literal <think>x</think>", {"confidence":30}]';
		const arrayView = formatVerdictRaw(arrayRaw);
		expect(arrayView.isJson).toBe(true);
		expect(arrayView.formatted).toBe(true);
		expect(arrayView.thinking).toBeNull();
		expect(arrayView.hasThinking).toBe(false);
		expect(arrayView.body).toBe(JSON.stringify(JSON.parse(arrayRaw), null, 2));
		expect(arrayView.body).toContain('<think>x</think>');

		const truncatedArray = '["literal <think>x</think> tail';
		const truncatedArrayView = formatVerdictRaw(truncatedArray);
		expect(truncatedArrayView.body).toBe(truncatedArray);
		expect(truncatedArrayView.thinking).toBeNull();
		expect(truncatedArrayView.isJson).toBe(false);

		const proseArray = formatVerdictRaw('说明 ["<think>x</think>", 1]');
		expect(proseArray.isJson).toBe(true);
		expect(proseArray.thinking).toBeNull();
		expect(proseArray.body).toContain('说明');
		expect(proseArray.body).toContain('<think>x</think>');
		expect(proseArray.body).toContain('[\n  "<think>x</think>",\n  1\n]');
	});

	it('skips non-json fenced blocks and still finds the following json fence', () => {
		const raw = '```js\ncode\n```\n```json\n{"a":1}\n```';
		const result = formatVerdictRaw(raw);
		expect(result.isJson).toBe(true);
		expect(result.formatted).toBe(true);
		expect(result.thinking).toBeNull();
		expect(result.body).toContain('```js\ncode\n```');
		expect(result.body).toContain('{\n  "a": 1\n}');
		expect(result.body).not.toContain('```json');
	});

	it('falls back to original text for deeply nested or oversized pretty JSON', () => {
		const depth = MAX_JSON_NESTING_DEPTH + 2;
		const deep = `${'['.repeat(depth)}0${']'.repeat(depth)}`;
		const deepResult = formatVerdictRaw(deep);
		expect(deepResult.body).toBe(deep);
		expect(deepResult.thinking).toBeNull();
		expect(deepResult.isJson).toBe(false);
		expect(deepResult.formatted).toBe(false);

		const nestedDepth = 24;
		const bigRaw = `${'['.repeat(nestedDepth)}${Array.from(
			{ length: 12_000 },
			() => '0'
		).join(',')}${']'.repeat(nestedDepth)}`;
		expect(bigRaw.length).toBeLessThan(MAX_VERDICT_SCAN_BYTES);
		const bigResult = formatVerdictRaw(bigRaw);
		expect(bigResult.body).toBe(bigRaw);
		expect(bigResult.thinking).toBeNull();
		expect(bigResult.isJson).toBe(false);
		expect(bigResult.formatted).toBe(false);
	});
});
