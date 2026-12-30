import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	for (const candidate of [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	]) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

const drawer = readWebFile('src/lib/components/alerts/AlertDrawer.svelte');
const header = readWebFile('src/lib/components/alerts/AlertDrawerHeader.svelte');
const flowRail = readWebFile('src/lib/components/alerts/AlertFlowRail.svelte');
const flowSource = readWebFile('src/lib/alerts/flow.ts');
const interaction = readWebFile('src/lib/components/alerts/AlertInteractionTab.svelte');
const timeline = readWebFile('src/lib/components/alerts/AlertTimelineTab.svelte');
const detail = readWebFile('src/lib/components/alerts/AlertDetailTab.svelte');
const related = readWebFile('src/lib/components/alerts/AlertRelatedTab.svelte');
const triage = readWebFile('src/lib/components/alerts/AlertTriageAiTab.svelte');
const aiPanel = readWebFile('src/lib/components/alerts/AlertAiPanel.svelte');

describe('AlertDrawer layout and tabs', () => {
	it('uses the wider bounded drawer width', () => {
		expect(drawer).toContain('max-w-[min(94vw,680px)]');
		expect(drawer).not.toContain('max-w-[min(92vw,560px)]');
	});

	it('renders five fixed tabs with interaction content as the default', () => {
		for (const label of ['交互内容', '时间线', '关联', '处置与 AI', '详情']) {
			expect(drawer, label).toContain(label);
		}
		expect(drawer).toContain('let activeTab = $state<DrawerTab>(\'content\');');
		expect(drawer).toContain('role="tablist"');
		expect(drawer).toContain('role="tabpanel"');
		expect(drawer).toContain('aria-selected={activeTab === tab.key}');
		expect((drawer.match(/role="tabpanel"/g) ?? []).length).toBe(5);
		expect(drawer).toContain('<AlertDrawerHeader');
		expect(drawer).toContain('<AlertInteractionTab');
		expect(drawer).toContain('<AlertTimelineTab');
		expect(drawer).toContain('<AlertRelatedTab');
		expect(drawer).toContain('<AlertTriageAiTab');
		expect(drawer).toContain('<AlertDetailTab');
	});

	it('supports Arrow/Home/End keyboard navigation on the tablist', () => {
		expect(drawer).toContain("import { nextTabIndex } from '$lib/ui/tabs';");
		expect(drawer).toContain('onkeydown={handleTabKeydown}');
		expect(drawer).toContain('nextTabIndex(current, DRAWER_TABS.length, event.key)');
		expect(drawer).toContain('event.preventDefault();');
		expect(drawer).toContain("document.getElementById(`alert-tab-${tab.key}`)?.focus();");
	});

	it('keeps only the tab content scroller and removes nested scroll areas', () => {
		expect((drawer.match(/overflow-y-auto/g) ?? []).length).toBe(1);
		for (const [name, source] of [
			['drawer', drawer],
			['header', header],
			['flow rail', flowRail],
			['interaction', interaction],
			['timeline', timeline],
			['detail', detail],
			['related', related],
			['triage', triage],
			['ai panel', aiPanel]
		] as const) {
			expect(source, `${name} nested scroll`).not.toMatch(/max-h-\d|overflow-auto/);
		}
		expect(drawer.indexOf('<AlertDrawerHeader')).toBeLessThan(
			drawer.indexOf('overflow-y-auto')
		);
		expect(drawer.indexOf('role="tablist"')).toBeLessThan(drawer.indexOf('overflow-y-auto'));
	});

	it('loads payload automatically with stale-response guards and resets through remount/tokens', () => {
		expect(drawer).toContain('getAlertPayload');
		expect(drawer).toContain('void loadPayload(alert);');
		expect(drawer).toContain('payloadRequestToken');
		expect(drawer).toContain('detail.alert_id !== target.alert_id');
		expect(drawer).toContain('if (tab === \'content\' && !payload && !payloadLoading && !payloadError)');
	});

	it('keeps the fixed header summary and renders the attack-flow rail with ratio band and controls', () => {
		expect(header).toContain('h-[3px]');
		expect(header).toContain('severityBandClass');
		expect(header).toContain('data-testid="alert-triage-badge"');
		expect(header).toContain('signatureLabel(detail.signature, detail.signature_zh)');
		expect(header).toContain('data-testid="alert-signature-original"');
		expect(header).toContain('data-testid="alert-time"');
		expect(header).toContain('<AlertFlowRail {detail} {loading} />');
		expect(header).toContain('导出 JSON');
		expect(header).toContain('关闭');
		expect(drawer).toContain('loading={detailLoading}');

		expect(flowRail).toContain('flowRailView(detail)');
		expect(flowRail).toContain('data-testid="alert-flow-rail"');
		expect(flowRail).toContain('data-testid="alert-flow-src-ip"');
		expect(flowRail).toContain('data-testid="alert-flow-src-port"');
		expect(flowRail).toContain('data-testid="alert-flow-dst-ip"');
		expect(flowRail).toContain('data-testid="alert-flow-dst-port"');
		expect(flowRail).toContain('view.sourcePort');
		expect(flowRail).toContain('data-testid="alert-flow-event-badge"');
		expect(flowRail).toContain('data-testid="alert-rule-direction"');
		expect(flowRail).toContain('data-testid="alert-flow-ratio"');
		expect(flowRail).toContain('data-testid="alert-flow-toserver-bar"');
		expect(flowRail).toContain('data-testid="alert-flow-toclient-bar"');
		expect(flowRail).toContain('data-testid="alert-flow-summary"');
		expect(flowRail).toContain('data-testid="alert-flow-provenance"');
		expect(flowRail).toContain('view.provenanceText');
		expect(flowRail).toContain('正在加载流量统计…');
		expect(flowRail).toContain(
			'loading && !detail.flow_summary && !isFlowlessFlowId(detail.flow_id)'
		);
		expect(flowRail).toContain('prefers-reduced-motion: reduce');
		expect(flowRail).toContain('requestAnimationFrame');

		expect(flowSource).toContain('flowSummaryView(alert)');
		expect(flowSource).toContain('流字节比例');
		expect(flowSource).toContain('流包数比例');
		expect(flowSource).toContain('流量比例');
		expect(flowSource).toContain('flowRatioAriaLabel');
	});

	it('renders payload text/hex modes, empty reasons and PCAP in the interaction tab', () => {
		expect(interaction).toContain('data-testid="alert-payload-section"');
		expect(interaction).toContain('PAYLOAD_SCOPE_NOTE');
		expect(interaction).toContain('payloadLengthLabel(payload.payload_length)');
		expect(interaction).toContain('aria-pressed={viewMode === \'text\'}');
		expect(interaction).toContain('aria-pressed={viewMode === \'hex\'}');
		expect(interaction).toContain('Hex + ASCII');
		expect(interaction).toContain('hexDumpRows(decodedBytes, 16)');
		expect(interaction).toContain('payloadEmptyMessage(detail.rule_source)');
		expect(interaction).toContain('data-testid="alert-payload-empty"');
		expect(interaction).toContain('payloadHasPrintable(payload)');
		expect(interaction).toContain('payloadHexMessage(payload)');
		expect(interaction).toContain("hasPrintable ? '可读文本已脱敏' : '无可读文本'");
		expect(interaction).toContain('本次响应不含可读文本');
		expect(interaction).toContain('data-testid="alert-payload-hex-message"');
		expect(interaction).toContain('data-testid="alert-pcap-section"');
		expect(interaction).toContain('下载抓包文件');
	});

	it('renders the flow response excerpt section with metadata, truncation and empty states', () => {
		expect(interaction).toContain('data-testid="alert-response-section"');
		expect(interaction).toContain('响应内容');
		expect(interaction).toContain('RESPONSE_SCOPE_NOTE');
		expect(interaction).toContain('payload.has_response');
		expect(interaction).toContain('responseStatusLabel(payload.response_status)');
		expect(interaction).toContain('responseContentTypeLabel(payload.response_content_type)');
		expect(interaction).toContain('responseLengthLabel(payload.response_length)');
		expect(interaction).toContain('data-testid="alert-response-status"');
		expect(interaction).toContain('data-testid="alert-response-content-type"');
		expect(interaction).toContain('data-testid="alert-response-length"');
		expect(interaction).toContain('payload.response_truncated');
		expect(interaction).toContain('RESPONSE_TRUNCATED_NOTICE');
		expect(interaction).toContain('data-testid="alert-response-truncated"');
		expect(interaction).toContain('responseHasPrintable(payload)');
		expect(interaction).toContain('data-testid="alert-response-text"');
		expect(interaction).toContain('responseText(payload)');
		expect(interaction).toContain('data-testid="alert-response-no-text"');
		expect(interaction).toContain('RESPONSE_EMPTY_MESSAGE');
		expect(interaction).toContain('data-testid="alert-response-empty"');
		const payloadSectionIndex = interaction.indexOf('data-testid="alert-payload-section"');
		const responseSectionIndex = interaction.indexOf('data-testid="alert-response-section"');
		const pcapSectionIndex = interaction.indexOf('data-testid="alert-pcap-section"');
		// Final `{:else}` covers payload === null without loading/error so the
		// response section never renders a bare heading.
		const responseSection = interaction.slice(responseSectionIndex, pcapSectionIndex);
		expect(responseSection).toMatch(/\{:else\}\s*<p[^>]*data-testid="alert-response-empty"/);
		expect(responseSection).not.toContain('{:else if payload}');
		expect(responseSectionIndex).toBeGreaterThan(payloadSectionIndex);
		expect(pcapSectionIndex).toBeGreaterThan(responseSectionIndex);
	});

	it('renders timeline windows, structured entries, current alert highlight and notices', () => {
		expect(timeline).toContain('TIMELINE_WINDOW_OPTIONS');
		expect(timeline).toContain('onclick={() => onWindowChange(option.seconds)}');
		expect(timeline).toContain('aria-pressed={windowSeconds === option.seconds}');
		expect(timeline).toContain('timelineEntryView(entry)');
		expect(timeline).toContain('timelineEntryTimeLines(entry.ts, detail.ts)');
		expect(timeline).toContain('timelineEntryTimeLabel(timeline.items[0].ts, detail.ts)');
		expect(timeline).toContain('TIMELINE_TRUNCATED_NOTICE');
		expect(timeline).toContain('TIMELINE_NO_FLOW_NOTICE');
		expect(timeline).toContain('data-current={current ? \'true\' : undefined}');
		expect(timeline).toContain('onclick={() => onOpenAlert(entry)}');
		expect(timeline).toContain('timelineExpandLabel(visible, timeline.items.length)');
		expect(timeline).toContain('!isFlowlessFlowId(detail.flow_id)');
		expect(timeline).toContain('isFlowlessFlowId(detail.flow_id)');
		expect(drawer).toContain('if (isFlowlessFlowId(target.flow_id))');
		expect(drawer).toContain(
			'if (seconds === timelineWindow || isFlowlessFlowId(detail.flow_id)) return;'
		);
	});

	it('splits detail fields and raw record / raw JSON without nested scroll', () => {
		expect(detail).toContain('基本信息');
		expect(detail).toContain('地理信息');
		expect(detail).toContain('扩展信息');
		expect(detail).toContain('原始告警记录');
		expect(detail).toContain('原始数据');
		expect(detail).toContain('规则方向');
		expect(detail).toContain('查看原始告警记录');
		expect(triage).toContain('data-testid="alert-triage-section"');
		expect(triage).toContain('<AlertAiPanel');
		expect(triage).toContain('创建抑制规则');
		expect(triage).toContain('现有抑制规则');
	});
});
