import { describe, it } from 'node:test';
import assert from 'node:assert';
import { CoachingService, escapeHtml } from '../server/services/phishpilot/coachingService.js';
import { isInternalAddress, isOwnReply } from '../server/services/phishpilot/mailboxPoller.js';
import type { PhishPilotReport } from '../server/types/phishpilot.js';

function report(verdict: PhishPilotReport['verdict'], subject: string, items: { condition: string; detail: string }[] = []): PhishPilotReport {
  return {
    verdict,
    riskScore: verdict === 'PHISHING' ? 80 : 10,
    emailSummary: { subject },
    riskBreakdown: { items: items.map(i => ({ ...i, points: 10, triggered: true })) },
  } as unknown as PhishPilotReport;
}

describe('PhishPilot replies to reporters', () => {
  it('escapes the reported subject and finding details (they come from the attacker)', () => {
    const { html } = CoachingService.generateCoachingHtml(
      report('SUSPICIOUS', '<a href="https://evil.example">Click</a>', [{ condition: 'X', detail: '<img src=x onerror=alert(1)>' }]),
      'anna.andersson@vermiculus.se', 'it@vermiculus.se');
    assert.ok(!html.includes('<a href="https://evil.example">'));
    assert.ok(!html.includes('<img src=x'));
    assert.ok(html.includes('&lt;a href=&quot;https://evil.example&quot;&gt;'));
    assert.strictEqual(escapeHtml(`<'&">`), '&lt;&#39;&amp;&quot;&gt;');
  });

  it('a phishing reply does not claim the mail was quarantined and names the real contact', () => {
    const { html } = CoachingService.generateCoachingHtml(report('PHISHING', 'Invoice'), 'anna', 'it@vermiculus.se');
    assert.ok(!/quarantin|blocked across/i.test(html));
    assert.ok(!html.includes('example.com'));
    assert.ok(html.includes('it@vermiculus.se'));
  });

  it('a legitimate verdict is not presented as a guarantee', () => {
    const { subject, html } = CoachingService.generateCoachingHtml(report('LEGITIMATE', 'Hello'), 'anna', 'it@vermiculus.se');
    assert.ok(subject.startsWith('[PhishPilot Analysis] No Threat Found: '));
    assert.ok(!/verified safe|zero malicious|safe to proceed|safely open/i.test(html));
    assert.ok(/not a guarantee/i.test(html));
  });

  it('a Microsoft attack simulation gets the "well spotted" reply', () => {
    const { subject, html } = CoachingService.generateCoachingHtml(
      report('PHISHING', '[GitHub] Workflow run failed', [{ condition: 'Phishing Simulation Link', detail: 'mcsharepoint.com' }]),
      'anna', 'it@vermiculus.se');
    assert.ok(subject.includes('Phishing Simulation - Well Spotted'));
    assert.ok(html.includes('phishing simulation'));
  });
});

describe('PhishPilot mailbox poller rules', () => {
  const mailbox = 'emailreport@vermiculus.se';

  it('recognises its own replies, also when forwarded back', () => {
    assert.ok(isOwnReply('[PhishPilot Analysis] No Threat Found: x', 'someone@vermiculus.se', mailbox));
    assert.ok(isOwnReply('FW: [PhishPilot Analysis] Verified Safe: x', undefined, mailbox));
    assert.ok(isOwnReply('Sv: Vb: [PhishPilot Analysis] x', undefined, mailbox));
    assert.ok(isOwnReply('Anything', 'EmailReport@vermiculus.se', mailbox));
    assert.ok(!isOwnReply('[GitHub] Workflow run failed', 'simon@vermiculus.se', mailbox));
  });

  it('replies only to addresses in our own organisation', () => {
    assert.ok(isInternalAddress('simon.heine@vermiculus.se', mailbox));
    assert.ok(isInternalAddress('Simon <simon.heine@VERMICULUS.SE>', mailbox));
    assert.ok(!isInternalAddress('attacker@evil.example', mailbox));
    assert.ok(!isInternalAddress('x@vermiculus.se.evil.example', mailbox));
  });
});
