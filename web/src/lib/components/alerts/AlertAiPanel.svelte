<script lang="ts">
	import { resolve } from '$app/paths';
	import { onDestroy, onMount, untrack } from 'svelte';

	import type { AlertItem } from '$lib/api/client';
	import {
		AI_VERDICT_UNPARSED_NOTICE,
		aiConfidenceBarClass,
		aiConfidencePercent,
		aiErrorMessage,
		aiVerdictMeta,
		analyzeAlertAi,
		askAlertAi,
		clearAlertAi,
		formatAiConfidence,
		formatAiTimestamp,
		formatContextJson,
		formatVerdictRaw,
		getAlertAi,
		invalidAiResponse,
		normalizeAiVerdict,
		sortAiMessages,
		validateAiQuestion,
		verdictContextText,
		type AlertAiAnalyzeResult,
		type AlertAiMessage,
		type AlertAiVerdictEntry
	} from '$lib/alerts/ai';
	import { sessionStore } from '$lib/auth/session';

	interface Props {
		alert: Pick<AlertItem, 'alert_id' | 'sensor_id'>;
		canWrite: boolean;
	}

	let { alert, canWrite }: Props = $props();

	let loaded = $state(false);
	let loadError = $state<string | null>(null);
	let available = $state(false);
	let verdictEntry = $state<AlertAiVerdictEntry | null>(null);
	let messages = $state<AlertAiMessage[]>([]);
	let contextText = $state<string | null>(null);

	let analyzing = $state(false);
	let analyzeError = $state<string | null>(null);
	let clearing = $state(false);
	let clearError = $state<string | null>(null);

	let questionDraft = $state('');
	let questionError = $state<string | null>(null);
	let asking = $state(false);
	let askError = $state<string | null>(null);
	let pendingQuestion = $state<string | null>(null);
	let pendingAskedAt = $state('');
	let pendingActorName = $state('');
	let streamingAnswer = $state('');

	let requestEpoch = 0;
	let activeKey = '';
	let loadAbort: AbortController | null = null;
	let analyzeAbort: AbortController | null = null;
	let askAbort: AbortController | null = null;
	let clearAbort: AbortController | null = null;

	let parsedVerdict = $derived(verdictEntry ? normalizeAiVerdict(verdictEntry.parsed) : null);
	let rawView = $derived(
		verdictEntry && parsedVerdict === null ? formatVerdictRaw(verdictEntry.raw) : null
	);
	let isAdmin = $derived($sessionStore.user?.effective_role === 'admin');
	let isBusy = $derived(analyzing || asking || clearing);
	let orderedMessages = $derived(sortAiMessages(messages));
	let conversationMessages = $derived(
		orderedMessages.filter(
			(message) => message.kind === 'question' || message.kind === 'answer'
		)
	);
	let hasHistory = $derived(conversationMessages.length > 0);
	let questionCount = $derived(
		conversationMessages.filter((message) => message.kind === 'question').length
	);

	function abortInFlight(): void {
		loadAbort?.abort();
		analyzeAbort?.abort();
		askAbort?.abort();
		clearAbort?.abort();
		loadAbort = null;
		analyzeAbort = null;
		askAbort = null;
		clearAbort = null;
	}


	function resetState(): void {
		requestEpoch += 1;
		abortInFlight();
		loaded = false;
		loadError = null;
		available = false;
		verdictEntry = null;
		messages = [];
		contextText = null;
		analyzing = false;
		analyzeError = null;
		clearing = false;
		clearError = null;
		questionDraft = '';
		questionError = null;
		asking = false;
		askError = null;
		pendingQuestion = null;
		pendingAskedAt = '';
		pendingActorName = '';
		streamingAnswer = '';
	}

	function clearPendingAskState(): void {
		askError = null;
		pendingQuestion = null;
		pendingAskedAt = '';
		pendingActorName = '';
		streamingAnswer = '';
	}

	function contextTextFromValue(context: unknown): string | null {
		if (context === null || context === undefined) return null;
		const text = formatContextJson(context);
		return text.trim() === '' ? null : text;
	}

	function verdictEntryFromAnalyze(result: AlertAiAnalyzeResult): AlertAiVerdictEntry {
		if (
			!result ||
			typeof result !== 'object' ||
			!result.message ||
			typeof result.message !== 'object' ||
			typeof result.message.id !== 'string' ||
			typeof result.message.created_at !== 'string'
		) {
			throw invalidAiResponse();
		}
		const message = result.message;
		return {
			message_id: message.id,
			parsed: normalizeAiVerdict(result.verdict),
			raw: typeof result.raw === 'string' ? result.raw : '',
			model: message.model ?? null,
			created_at: message.created_at
		};
	}

	async function loadThread(alertId: string, sensorId: string, epoch: number): Promise<void> {
		loadError = null;
		loadAbort?.abort();
		const controller = new AbortController();
		loadAbort = controller;
		try {
			const thread = await getAlertAi(
				alertId,
				{ sensor_id: sensorId },
				{ signal: controller.signal }
			);
			if (epoch !== requestEpoch || controller.signal.aborted) return;
			if (
				!thread ||
				typeof thread !== 'object' ||
				typeof thread.available !== 'boolean' ||
				!Array.isArray(thread.messages)
			) {
				throw invalidAiResponse();
			}
			if (loadAbort === controller) loadAbort = null;
			available = thread.available;
			verdictEntry = thread.verdict ?? null;
			messages = sortAiMessages(thread.messages);
			contextText = verdictContextText(messages, verdictEntry?.message_id ?? null);
			loaded = true;
			loadError = null;
		} catch (error) {
			if (controller.signal.aborted || epoch !== requestEpoch) return;
			if (loadAbort === controller) loadAbort = null;
			loadError = aiErrorMessage(error);
		}
	}

	function retryLoad(): void {
		loadError = null;
		void loadThread(alert.alert_id, alert.sensor_id, requestEpoch);
	}

	onMount(() => {
		activeKey = `${alert.alert_id}:${alert.sensor_id}`;
		void loadThread(alert.alert_id, alert.sensor_id, requestEpoch);
	});

	onDestroy(() => {
		requestEpoch += 1;
		abortInFlight();
	});

	$effect(() => {
		const alertId = alert.alert_id;
		const sensorId = alert.sensor_id;
		const key = `${alertId}:${sensorId}`;
		untrack(() => {
			if (activeKey === '' || key === activeKey) return;
			activeKey = key;
			resetState();
			void loadThread(alertId, sensorId, requestEpoch);
		});
	});

	async function runAnalyze(): Promise<void> {
		if (!canWrite || !available || isBusy) return;
		analyzeAbort?.abort();
		const controller = new AbortController();
		analyzeAbort = controller;
		const epoch = requestEpoch;
		analyzing = true;
		analyzeError = null;
		clearPendingAskState();
		try {
			const result = await analyzeAlertAi(
				alert.alert_id,
				{ sensor_id: alert.sensor_id },
				{ signal: controller.signal }
			);
			if (epoch !== requestEpoch || controller.signal.aborted) return;
			const entry = verdictEntryFromAnalyze(result);
			const nextMessages = sortAiMessages([
				...messages.filter((message) => message.id !== result.message.id),
				result.message
			]);
			verdictEntry = entry;
			messages = nextMessages;
			const persistedContext = verdictContextText(nextMessages, entry.message_id);
			contextText =
				result.context !== null && result.context !== undefined
					? contextTextFromValue(result.context)
					: persistedContext;
			analyzeError = null;
			clearPendingAskState();
		} catch (error) {
			if (controller.signal.aborted || epoch !== requestEpoch) return;
			analyzeError = aiErrorMessage(error);
		} finally {
			if (epoch === requestEpoch) {
				analyzing = false;
				if (analyzeAbort === controller) analyzeAbort = null;
			}
		}
	}

	async function sendQuestion(questionOverride?: string): Promise<void> {
		if (!canWrite || !available || !verdictEntry || isBusy) return;
		const rawQuestion = questionOverride ?? questionDraft;
		const validation = validateAiQuestion(rawQuestion);
		if (validation) {
			questionError = validation;
			return;
		}
		const question = rawQuestion.trim();
		questionError = null;
		askError = null;
		askAbort?.abort();
		const controller = new AbortController();
		askAbort = controller;
		const epoch = requestEpoch;
		const askedAt = new Date().toISOString();
		const actorName = ($sessionStore.user?.username ?? '').trim() || '当前用户';
		pendingQuestion = question;
		pendingAskedAt = askedAt;
		pendingActorName = actorName;
		streamingAnswer = '';
		asking = true;
		if (questionOverride === undefined) questionDraft = '';
		try {
			const message = await askAlertAi(
				alert.alert_id,
				question,
				{ sensor_id: alert.sensor_id },
				{
					signal: controller.signal,
					onDelta: (text) => {
						if (epoch !== requestEpoch || controller.signal.aborted) return;
						streamingAnswer += text;
					}
				}
			);
			if (epoch !== requestEpoch || controller.signal.aborted) return;
			const maxSeq = messages.reduce(
				(max, entry) => Math.max(max, entry.seq),
				0
			);
			const answerSeq =
				typeof message.seq === 'number' && Number.isFinite(message.seq)
					? message.seq
					: maxSeq + 2;
			const questionSeq = Math.max(1, answerSeq - 1);
			const questionMessage: AlertAiMessage = {
				id: `pending-question-${questionSeq}-${askedAt}`,
				alert_id: alert.alert_id,
				seq: questionSeq,
				kind: 'question',
				content: question,
				context_json: null,
				model: null,
				actor_id: null,
				actor_name: actorName,
				complete: true,
				created_at: askedAt
			};
			messages = sortAiMessages([...messages, questionMessage, message]);
			pendingQuestion = null;
			pendingAskedAt = '';
			pendingActorName = '';
			streamingAnswer = '';
			askError = null;
		} catch (error) {
			if (controller.signal.aborted || epoch !== requestEpoch) return;
			askError = aiErrorMessage(error);
		} finally {
			if (epoch === requestEpoch) {
				asking = false;
				if (askAbort === controller) askAbort = null;
			}
		}
	}

	function handleQuestionKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Enter' || event.shiftKey || event.isComposing) return;
		if (!canWrite || isBusy) return;
		event.preventDefault();
		void sendQuestion();
	}

	async function runClear(): Promise<void> {
		if (!canWrite || !available || isBusy) return;
		clearAbort?.abort();
		const controller = new AbortController();
		clearAbort = controller;
		const epoch = requestEpoch;
		clearing = true;
		clearError = null;
		try {
			await clearAlertAi(
				alert.alert_id,
				{ sensor_id: alert.sensor_id },
				{ signal: controller.signal }
			);
			if (epoch !== requestEpoch || controller.signal.aborted) return;
			verdictEntry = null;
			messages = [];
			contextText = null;
			analyzeError = null;
			askError = null;
			questionError = null;
			questionDraft = '';
			pendingQuestion = null;
			pendingAskedAt = '';
			pendingActorName = '';
			streamingAnswer = '';
		} catch (error) {
			if (controller.signal.aborted || epoch !== requestEpoch) return;
			clearError = aiErrorMessage(error);
		} finally {
			if (epoch === requestEpoch) {
				clearing = false;
				if (clearAbort === controller) clearAbort = null;
			}
		}
	}

	function requestClear(): void {
		if (!canWrite || isBusy) return;
		if (typeof confirm !== 'function') {
			clearError = '当前环境无法显示确认对话框，未执行清空操作。';
			return;
		}
		let confirmed: boolean;
		try {
			confirmed = confirm('确定清空该告警的 AI 研判与对话记录？');
		} catch {
			clearError = '确认对话框不可用，未执行清空操作。';
			return;
		}
		if (!confirmed) return;
		void runClear();
	}
</script>

{#if loadError && !loaded}
	<section
		class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4"
		data-testid="alert-ai-section"
		aria-labelledby="alert-ai-heading"
	>
		<h3 id="alert-ai-heading" class="text-[13px] leading-5 font-semibold text-ink">AI 研判</h3>
		<div
			class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			<span class="break-words">AI 研判加载失败：{loadError}</span>
			<button type="button" class="btn btn-sm btn-secondary" onclick={retryLoad}>重试</button>
		</div>
	</section>
{:else if !loaded}
	<!-- Waiting for the initial thread lookup; render nothing to avoid flashing an empty section. -->
{:else if !available}
	{#if isAdmin}
		<section
			class="px-3 py-3.5 sm:px-4 sm:py-4"
			data-testid="alert-ai-unconfigured"
			aria-labelledby="alert-ai-unconfigured-heading"
		>
			<h3 id="alert-ai-unconfigured-heading" class="sr-only">AI 研判</h3>
			<p class="text-[12px] text-ink-3">
				尚未配置 AI 研判，<a
					href={resolve('/settings')}
					class="font-medium text-link hover:text-link-hover hover:underline">前往设置</a
				>。
			</p>
		</section>
	{/if}
{:else}
	<section
		class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4"
		data-testid="alert-ai-section"
		aria-labelledby="alert-ai-heading"
	>
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex flex-wrap items-baseline gap-2">
				<h3 id="alert-ai-heading" class="text-[13px] leading-5 font-semibold text-ink">AI 研判</h3>
				{#if verdictEntry}
					<span class="text-[11px] text-ink-3">1 条判决</span>
				{/if}
			</div>
			{#if canWrite && (verdictEntry || hasHistory)}
				<div class="flex flex-wrap items-center gap-1.5">
					{#if verdictEntry}
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={!canWrite || isBusy}
							onclick={() => void runAnalyze()}
						>
							{analyzing ? '研判中…' : '重新研判'}
						</button>
					{/if}
					{#if verdictEntry || hasHistory}
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							disabled={!canWrite || isBusy}
							onclick={requestClear}
						>
							{clearing ? '清空中…' : '清空'}
						</button>
					{/if}
				</div>
			{/if}
		</div>

		{#if analyzing && verdictEntry}
			<p class="text-[12px] text-ink-3" role="status" aria-live="polite">
				正在重新研判，请稍候…
			</p>
		{/if}

		{#if clearError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				<span class="break-words">清空失败：{clearError}</span>
			</div>
		{/if}

		{#if verdictEntry}
			<div
				class="space-y-2.5 border border-line-strong bg-surface p-2.5"
				data-testid="alert-ai-verdict"
			>
				{#if parsedVerdict}
					{@const parsed = parsedVerdict}
					{@const meta = aiVerdictMeta(parsed.verdict)}
					<div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
						<span class="badge {meta.className}" data-testid="alert-ai-verdict-badge">
							{meta.label}
						</span>
						<span class="inline-flex items-baseline gap-1 text-[12px] text-ink-3 whitespace-nowrap">
							置信度
							<span
								class="num text-[15px] leading-none font-semibold text-ink"
								data-testid="alert-ai-confidence"
							>
								{formatAiConfidence(parsed.confidence)}
							</span>
						</span>
						<span
							class="block h-1 min-w-[60px] flex-1 overflow-hidden bg-line"
							role="img"
							aria-label={`置信度 ${formatAiConfidence(parsed.confidence)}`}
						>
							<span
								class="block h-full {aiConfidenceBarClass(parsed.verdict)}"
								style={`width: ${aiConfidencePercent(parsed.confidence) ?? 0}%`}
							></span>
						</span>
					</div>
					<p
						class="break-words whitespace-pre-wrap text-[13px] leading-[1.55] text-ink"
						data-testid="alert-ai-summary"
					>
						{parsed.summary || '—'}
					</p>
					<div>
						<h5 class="text-[11px] leading-[1.4] font-semibold tracking-[0.02em] text-ink-3">
							理由
						</h5>
						{#if parsed.reasons.length > 0}
							<ul class="mt-1 list-disc space-y-0.5 pl-4 text-[12px] leading-[1.55] text-ink-2">
								{#each parsed.reasons as reason, index (index)}
									<li class="break-words whitespace-pre-wrap">{reason}</li>
								{/each}
							</ul>
						{:else}
							<p class="mt-1 text-[12px] text-ink-3">无</p>
						{/if}
					</div>
					<div>
						<h5 class="text-[11px] leading-[1.4] font-semibold tracking-[0.02em] text-ink-3">
							建议动作
						</h5>
						<p
							class="mt-1 border-l-2 border-primary bg-sunken px-2 py-1.5 text-[12px] leading-[1.5] break-words whitespace-pre-wrap text-ink"
						>
							{parsed.suggested_action || '—'}
						</p>
					</div>
					<div>
						<h5 class="text-[11px] leading-[1.4] font-semibold tracking-[0.02em] text-ink-3">
							缺失证据
						</h5>
						{#if parsed.missing_context.length > 0}
							<ul class="mt-1 list-disc space-y-0.5 pl-4 text-[12px] leading-[1.5] text-ink-2">
								{#each parsed.missing_context as item, index (index)}
									<li class="break-words whitespace-pre-wrap">{item}</li>
								{/each}
							</ul>
						{:else}
							<p class="mt-1 text-[12px] text-ink-3">无</p>
						{/if}
					</div>
				{:else}
					<div class="space-y-2" data-testid="alert-ai-unparsed-block">
						<div class="flex flex-wrap items-center gap-1.5">
							<span
								class="badge border-warn-line bg-warn-bg text-warn"
								data-testid="alert-ai-unparsed"
							>
								{AI_VERDICT_UNPARSED_NOTICE}
							</span>
							<span class="text-[11px] text-ink-3">模型输出未能解析为约定结构</span>
						</div>
						<p
							class="text-[12px] leading-snug text-ink-2"
							data-testid="alert-ai-unparsed-hint"
						>
							模型未按约定 JSON 结构或字段返回（也可能因上游未提供 finish_reason 而被截断）。
							{#if canWrite}
								可点击「重新研判」重试；
							{:else}
								请由分析员或管理员重新研判；
							{/if}
							若反复出现，请管理员检查模型配置与 <span class="font-mono">max_output_tokens</span> 上限。
						</p>
						{#if rawView?.hasThinking && rawView.thinking}
							<details class="border border-line bg-sunken" data-testid="alert-ai-thinking">
								<summary class="cursor-pointer px-2.5 py-1.5 text-[12px] font-medium text-ink-2">
									模型思考过程
								</summary>
								<pre
									class="border-t border-line p-2.5 font-mono text-[12px] leading-5 break-words whitespace-pre-wrap text-ink-2"
									data-testid="alert-ai-thinking-text">{rawView.thinking}</pre
								>
							</details>
						{/if}
						<div class="space-y-1">
							<p class="text-[11px] leading-[1.4] font-semibold tracking-[0.02em] text-ink-3">
								{rawView?.isJson ? '模型返回内容（已格式化 JSON）' : '模型原始返回（未解析为 JSON）'}
							</p>
							<pre
								class="border border-line bg-sunken p-2.5 font-mono text-[12px] leading-5 break-words whitespace-pre-wrap text-ink-2"
								data-testid="alert-ai-raw-body">{rawView?.body || '—'}</pre
							>
						</div>
					</div>
				{/if}
				<div
					class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-line pt-2 text-[11px] leading-[1.5] text-ink-3"
				>
					<span class="break-words">模型：{verdictEntry.model?.trim() || '—'}</span>
					<span class="num" data-testid="alert-ai-verdict-time">
						生成时间：{formatAiTimestamp(verdictEntry.created_at)}
					</span>
				</div>
				<p class="text-[11px] leading-[1.5] text-ink-3">仅供辅助，不改变处置状态。</p>
			</div>

			{#if contextText !== null && contextText !== ''}
				<details class="border border-line bg-sunken" data-testid="alert-ai-context">
					<summary class="cursor-pointer px-2.5 py-1.5 text-[12px] font-medium text-ink-2">
						查看本次发送的上下文
					</summary>
					<div class="border-t border-line p-2">
						<div class="term-block">
							<pre class="p-2.5 text-[11px] leading-4 break-words whitespace-pre-wrap">{contextText}</pre>
						</div>
					</div>
				</details>
			{/if}
		{:else}
			<div class="space-y-2">
				{#if canWrite}
					<button
						type="button"
						class="btn btn-md btn-primary"
						disabled={isBusy || !loaded}
						onclick={() => void runAnalyze()}
					>
						{analyzing ? '研判中…' : 'AI 研判'}
					</button>
					{#if analyzing}
						<p class="text-[12px] text-ink-3" role="status" aria-live="polite">
							正在进行 AI 研判，请稍候…
						</p>
					{/if}
				{:else}
					<p class="text-[12px] text-ink-3">当前账号为只读，仅可查看已有的 AI 研判结论与对话。</p>
				{/if}
			</div>
		{/if}

		{#if analyzeError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				<span class="break-words">AI 研判失败：{analyzeError}</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={!canWrite || isBusy}
					onclick={() => void runAnalyze()}
				>
					重试
				</button>
			</div>
		{/if}

		{#if verdictEntry}
			{#if hasHistory || pendingQuestion !== null || asking || askError}
				<h4 id="alert-ai-conversation-heading" class="sr-only">AI 追问记录</h4>
				<div
					class="space-y-1.5"
					data-testid="alert-ai-conversation"
					role="log"
					aria-labelledby="alert-ai-conversation-heading"
					aria-live="polite"
					aria-relevant="additions text"
				>
					<p class="text-[11px] leading-[1.5] text-ink-3">
						对话 · {questionCount + (pendingQuestion !== null ? 1 : 0)} 轮
					</p>
					{#each conversationMessages as message (message.id)}
						{#if message.kind === 'question'}
							<div
								class="border border-line bg-sunken px-2.5 py-2"
								data-testid="alert-ai-question"
								data-seq={message.seq}
							>
								<div
									class="flex flex-wrap items-center justify-between gap-2 text-[11px] leading-4 text-ink-3"
								>
									<span class="font-semibold text-ink-2">{message.actor_name?.trim() || '未知用户'}</span>
									<span class="num">{formatAiTimestamp(message.created_at)}</span>
								</div>
								<p class="mt-1 break-words whitespace-pre-wrap text-[13px] text-ink">
									{message.content}
								</p>
							</div>
						{:else if message.kind === 'answer'}
							<div
								class="border border-line border-l-2 border-l-sankey-event bg-surface px-2.5 py-2"
								data-testid="alert-ai-answer"
								data-seq={message.seq}
							>
								<div
									class="flex flex-wrap items-center justify-between gap-2 text-[11px] leading-4 text-ink-3"
								>
									<span>
										AI 助手{#if message.model?.trim()}
											· {message.model.trim()}{/if}
										{#if !message.complete}
											<span class="badge border-warn-line bg-warn-bg text-warn">未完成</span>
										{/if}
									</span>
									<span class="num">{formatAiTimestamp(message.created_at)}</span>
								</div>
								<p class="mt-1 break-words whitespace-pre-wrap text-[13px] text-ink">
									{message.content}
								</p>
							</div>
						{/if}
					{/each}

					{#if pendingQuestion !== null}
						<div
							class="border border-line bg-sunken px-2.5 py-2"
							data-testid="alert-ai-pending-question"
						>
							<div
								class="flex flex-wrap items-center justify-between gap-2 text-[11px] leading-4 text-ink-3"
							>
								<span class="font-semibold text-ink-2">{pendingActorName || '当前用户'}</span>
								<span class="num">{formatAiTimestamp(pendingAskedAt)}</span>
							</div>
							<p class="mt-1 break-words whitespace-pre-wrap text-[13px] text-ink">
								{pendingQuestion}
							</p>
						</div>
						{#if asking || streamingAnswer.length > 0}
							<div
								class="border border-line border-l-2 border-l-sankey-event bg-surface px-2.5 py-2"
								data-testid="alert-ai-streaming-answer"
								role="status"
								aria-live="polite"
							>
								<div class="text-[11px] leading-4 text-ink-3">
									AI 助手{#if asking} · 回答中…{/if}{#if !asking && pendingQuestion !== null} · 未完成{/if}
								</div>
								{#if streamingAnswer.length > 0}
									<p
										class="mt-1 break-words whitespace-pre-wrap text-[13px] text-ink"
										data-testid="alert-ai-streaming-text"
									>
										{streamingAnswer}
									</p>
								{:else}
									<p class="mt-1 text-[12px] text-ink-3">AI 正在回答…</p>
								{/if}
							</div>
						{/if}
					{/if}

					{#if askError}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
							role="alert"
						>
							<span class="break-words">追问失败：{askError}</span>
							{#if pendingQuestion !== null}
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									disabled={!canWrite || isBusy}
									onclick={() => void sendQuestion(pendingQuestion ?? '')}
								>
									重试
								</button>
							{/if}
						</div>
					{/if}
				</div>
			{/if}

			{#if canWrite}
				<div class="space-y-1.5">
					<label for="alert-ai-question" class="field-label">追问</label>
					<div class="flex items-end gap-1.5">
						<textarea
							id="alert-ai-question"
							rows="2"
							class="input-area min-h-[44px] flex-1"
							placeholder="输入追问，Enter 发送，Shift+Enter 换行"
							value={questionDraft}
							oninput={(event) => {
								questionDraft = event.currentTarget.value;
								questionError = null;
							}}
							onkeydown={handleQuestionKeydown}
							disabled={!canWrite || isBusy}
						></textarea>
						<button
							type="button"
							class="btn btn-sm btn-primary shrink-0"
							disabled={!canWrite || isBusy || questionDraft.trim() === ''}
							onclick={() => void sendQuestion()}
						>
							{asking ? '发送中…' : '发送'}
						</button>
					</div>
					<span class="block text-[11px] text-ink-3">Enter 发送，Shift+Enter 换行</span>
					{#if questionError}
						<p class="text-[12px] text-danger" role="alert">{questionError}</p>
					{/if}
				</div>
			{/if}
		{/if}
	</section>
{/if}
