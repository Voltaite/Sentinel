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

const page = readWebFile('src/routes/alerts/+page.svelte');
const template = page.slice(page.indexOf('</script>'));

describe('alerts page grouped view contract', () => {
	it('uses the grouped APIs and keeps flat alert loading for expanded events', () => {
		for (const name of [
			'listAlertGroups',
			'listAlertGroupEvents',
			'listAlerts',
			'setAlertGroupsState',
			'GROUP_PAGE_SIZE',
			'GROUP_EVENT_PAGE_SIZE',
			'GROUP_ALERT_PAGE_SIZE',
			'buildGroupStateRequest',
			'buildEventAlertsQuery',
			'groupStateErrorMessage'
		]) {
			expect(page, `alerts page should use ${name}`).toContain(name);
		}
		expect(page).not.toContain('batchSetAlertState');
		expect(page).toContain('buildGroupStateRequest');
		expect(page).toContain('groupStateErrorMessage');
	});

	it('renders grouped rows with selection, rules, counts, mixed status and mobile summary', () => {
		for (const snippet of [
			'data-testid="alert-group-item"',
			'data-testid="alert-group-row"',
			'aria-expanded={expanded}',
			'aria-controls={panelId}',
			'aria-label={`选择告警组 ${primaryRule?.label ?? endpointText}`}',
			'data-testid="alert-group-rule"',
			'data-testid="alert-group-rule-source"',
			'data-testid="alert-group-mixed-detail"',
			'data-testid="alert-group-mobile-summary"',
			'data-testid="alert-group-mobile-count"',
			'data-testid="alert-group-mobile-status"',
			'data-testid="alert-group-host-compromised"',
			'data-testid="alert-group-mobile-host-compromised"',
			'group.host_compromised',
			'HOST_COMPROMISED_HINT',
			'hostCompromisedBadge()',
			'groupRuleDisplay(rule)',
			'groupStatusDot(',
			'formatProtocolValue(group.proto)',
			'value={draft.proto}',
			'组最高级别构成'
		]) {
			expect(template, `alerts template should contain ${snippet}`).toContain(snippet);
		}
		expect(template).not.toContain('选择告警 ${');
		expect(template).toContain('aria-label="整组处置备注"');
	});

	it('loads events and raw alerts lazily with accessible expand controls and drawer rows', () => {
		for (const snippet of [
			'data-testid="alert-group-expanded"',
			'data-testid="alert-group-actions"',
			'data-testid="alert-group-events"',
			'data-testid="alert-group-event-row"',
			'data-testid="alert-group-event-alerts"',
			'data-testid="alert-group-alert-row"',
			'data-testid="alert-host-compromised"',
			'alert.host_compromised',
			'data-alert-row-id={alert.alert_id}',
			'onclick={() => openAlert(alert)}',
			'data-testid={`alert-group-action-${action.status}`}',
			'data-testid="alert-group-action-error"',
			'data-column="status"',
			'grid-template-columns: {gridTemplate}'
		]) {
			expect(template, `alerts template should contain ${snippet}`).toContain(snippet);
		}
		expect(page).toContain('alertGridTemplate(columnPrefs)');
	});

	it('keeps read-only and group batch controls explicit', () => {
		for (const snippet of [
			'data-testid="alert-group-batch-bar"',
			'data-testid="alert-group-batch-submit"',
			'aria-label="批量处置状态"',
			'aria-label="批量处置备注"',
			'alert-group-batch-limit',
			'只读账号不可批量处置',
			'{readOnlyMessage}'
		]) {
			expect(template, `alerts template should contain ${snippet}`).toContain(snippet);
		}
		for (const snippet of [
			'readOnlyMessage',
			'batchNeedsEmptyNoteConfirm',
			'groupBatchValidationError',
			'planExpandedCacheRefresh',
			'resolveSelectedGroupSelectors',
			'clearGroupTriageErrors',
			'groupTriageGeneration',
			'mutationGuardCurrent',
			'refreshEpochCurrent'
		]) {
			expect(page, `alerts page should contain ${snippet}`).toContain(snippet);
		}
	});

	it('renders folded event times from real first/last timestamps instead of bucket starts', () => {
		expect(page).toContain('formatEventTime');
		expect(template).toContain('formatEventTime(event)');
		expect(template).toContain('{eventTime.label}');
		expect(template).toContain('title={eventTime.title}');
		expect(template).toContain('data-testid="alert-group-event-time"');
		expect(template).not.toContain('formatTimestamp(event.event_start)');
	});

	it('hides the duplicate first line when the group latest and first times match', () => {
		expect(template).toContain('latestText === firstText');
		expect(template).toContain('最近 ${latestText}');
		expect(template).toContain('首次 ${firstText}');
		expect(template.match(/\{#if !groupTimeSame\}/g)).toHaveLength(2);
		expect(template).toContain('title={groupTimeTitle}');
	});

	it('renders protocol values as plain text without badge boxes', () => {
		const protocolTags = [...template.matchAll(/<span[^>]*data-column="protocol"[^>]*>/g)].map(
			(match) => match[0]
		);
		expect(protocolTags).toHaveLength(2);
		const groupProtocolTag = protocolTags.find((tag) => tag.includes('hidden'));
		expect(groupProtocolTag).toBeTruthy();
		expect(groupProtocolTag).toContain('title={protocolText}');
		expect(groupProtocolTag).toContain('md:block');
		expect(groupProtocolTag).not.toMatch(/\bborder\b|\bbg-sunken\b|\bbadge\b|\bpx-1\b/);
		expect(template).toContain('{protocolText}');

		const rawProtocolTag = template.match(
			/<span[^>]*data-testid="alert-group-alert-protocol"[^>]*>/
		)?.[0];
		expect(rawProtocolTag).toBeTruthy();
		expect(rawProtocolTag).toContain('num');
		expect(rawProtocolTag).toContain('shrink-0');
		expect(rawProtocolTag).toContain('whitespace-nowrap');
		expect(rawProtocolTag).not.toMatch(/\bborder\b|\bbg-sunken\b|\bbadge\b/);
		expect(template).toContain('{alertProtocolText}');
	});

	it('never renders raw rule_source keys or upstream brand names on the alerts page', () => {
		expect(page).not.toContain('rule_source');
		expect(page).not.toMatch(/abuse\.ch|threatfox|urlhaus|sslbl|emerging\s*threats|et\/open|\bipsum\b/i);
		expect(page).not.toContain('sourceDisplayName');
	});
});
