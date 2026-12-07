/**
 * PhishPilot detection: realistic phishing that the old scorer called LEGITIMATE, and legitimate mail
 * that must stay LEGITIMATE. Runs offline (no URLHaus, VirusTotal or RDAP lookups) so results are
 * deterministic; online lookups only add signals on top of these.
 */
process.env.PHISHPILOT_OFFLINE = '1';

import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { EmailParserService } from '../server/services/phishpilot/emailParser.js';
import { HeaderAnalyzerService } from '../server/services/phishpilot/headerAnalyzer.js';
import { UrlAnalyzerService, shownDomain } from '../server/services/phishpilot/urlAnalyzer.js';
import { AttachmentAnalyzerService } from '../server/services/phishpilot/attachmentAnalyzer.js';
import { QrCodeAnalyzerService } from '../server/services/phishpilot/qrCodeAnalyzer.js';
import { RiskScorerService } from '../server/services/phishpilot/riskScorer.js';
import { HomoglyphDetector } from '../server/services/phishpilot/homoglyphDetector.js';
import { brandInForeignDomain, orgDomain, unwrapUrl } from '../server/services/phishpilot/domainUtils.js';

const FIXTURES = path.join(process.cwd(), 'test', 'fixtures', 'phishpilot');

async function score(file: string) {
  const parsed = await EmailParserService.parse(fs.readFileSync(path.join(FIXTURES, file)));
  const [headers, urls, atts, qr] = await Promise.all([
    HeaderAnalyzerService.analyze(parsed),
    UrlAnalyzerService.analyze(parsed),
    AttachmentAnalyzerService.analyze(parsed),
    QrCodeAnalyzerService.analyze(parsed),
  ]);
  const scl = Number(parsed.headersMap['x-ms-exchange-organization-scl']);
  const breakdown = RiskScorerService.analyze(parsed, headers, urls, atts, { eopDeliveryStatus: { spamConfidenceLevel: scl } }, qr);
  const fired = breakdown.items.filter(i => i.triggered).map(i => i.condition);
  return { parsed, headers, urls, atts, breakdown, fired };
}

describe('PhishPilot detection', () => {
  it('GitHub-branded Attack Simulation mail without delivery headers is PHISHING and named as a simulation', async () => {
    const r = await score('github_simulation_no_headers.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING', r.fired.join(', '));
    assert.ok(r.fired.includes('Phishing Simulation Link'), r.fired.join(', '));
    assert.ok(r.fired.includes('Sender Could Not Be Verified'), r.fired.join(', '));
    assert.ok(r.fired.includes('Brand Sender Address With Links Elsewhere'), r.fired.join(', '));
  });

  it('forged GitHub sender without authentication, linking to another domain, is not LEGITIMATE', async () => {
    const r = await score('github_spoof_no_headers.eml');
    assert.notStrictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE', r.fired.join(', '));
    assert.ok(r.fired.includes('Sender Could Not Be Verified'), r.fired.join(', '));
    assert.ok(r.fired.includes('Brand Sender Address With Links Elsewhere'), r.fired.join(', '));
  });

  it('authenticated GitHub notification linking to github.com stays LEGITIMATE', async () => {
    const r = await score('legit_github_notification.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE', r.fired.join(', '));
    assert.deepStrictEqual(r.fired, []);
  });

  it('internal mail (Exchange AuthAs Internal) without Authentication-Results is not "unverified"', async () => {
    const r = await score('legit_internal_no_auth_results.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE', r.fired.join(', '));
    assert.ok(!r.fired.includes('Sender Could Not Be Verified'));
  });

  it('Swedish Microsoft 365 password phish with valid SPF/DKIM/DMARC is PHISHING', async () => {
    const r = await score('swedish_credential_phish.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING');
    // Safe Links are unwrapped: the real destination is analysed, not outlook.com.
    assert.ok(r.urls.some(u => u.domain === 'login.m365-kontoverifiering.com'), r.urls.map(u => u.domain).join());
    assert.ok(!r.urls.some(u => u.domain.includes('safelinks')));
    // The form target inside the HTML attachment is found too.
    assert.ok(r.urls.some(u => u.domain === 'collect.m365-kontoverifiering.com' && u.inAttachment));
    for (const c of ['Sender Name Impersonates a Brand', 'Sender Domain Uses a Brand Name', 'Link Domain Uses a Brand Name', 'HTML or SVG Attachment', 'Malicious Attachment or Login Form in Attachment', 'Urgent or Coercive Language', 'Credential Harvesting Language']) {
      assert.ok(r.fired.includes(c), `expected "${c}" in ${r.fired.join(', ')}`);
    }
  });

  it('spoofed DocuSign that Microsoft marked compauth=fail is PHISHING', async () => {
    const r = await score('english_invoice_phish.eml');
    assert.strictEqual(r.headers.compauth?.result, 'fail');
    assert.strictEqual(r.headers.spf.result, 'softfail');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING');
    assert.ok(r.fired.includes('Microsoft Composite Authentication Failure'));
  });

  it('"mailbox full" phish with a link disguised as SharePoint is PHISHING', async () => {
    const r = await score('mailbox_full_phish.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING');
    assert.ok(r.fired.includes('Credential Request With a Disguised Link'), r.fired.join(', '));
  });

  for (const file of ['legit_internal_sharepoint.eml', 'legit_newsletter_esp.eml', 'legit_docusign.eml', 'legit_swedish_invoice.eml']) {
    it(`${file} stays LEGITIMATE`, async () => {
      const r = await score(file);
      assert.strictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE', `score ${r.breakdown.totalScore}: ${r.fired.join(', ')}`);
    });
  }

  it('a missing Authentication-Results header is never upgraded to pass from DNS records', async () => {
    const raw = [
      'From: Someone <a@example.org>',
      'To: b@vermiculus.se',
      'Subject: Hello',
      'Content-Type: text/plain',
      '',
      'Hi',
    ].join('\r\n');
    const parsed = await EmailParserService.parse(raw);
    const h = await HeaderAnalyzerService.analyze(parsed);
    assert.strictEqual(h.spf.result, 'unknown');
    assert.strictEqual(h.dkim.result, 'unknown');
    assert.strictEqual(h.dmarc.result, 'unknown');
  });

  it('reads the topmost Authentication-Results, so a forged lower one is ignored', async () => {
    const raw = [
      'Authentication-Results: spf=fail smtp.mailfrom=evil.example; dkim=none; dmarc=fail action=quarantine header.from=bank.example;compauth=fail reason=000',
      'Authentication-Results: spf=pass; dkim=pass; dmarc=pass',
      'From: Bank <info@bank.example>',
      'To: b@vermiculus.se',
      'Subject: Hello',
      'Content-Type: text/plain',
      '',
      'Hi',
    ].join('\r\n');
    const h = await HeaderAnalyzerService.analyze(await EmailParserService.parse(raw));
    assert.strictEqual(h.dmarc.result, 'fail');
    assert.strictEqual(h.compauth?.result, 'fail');
  });
});

describe('PhishPilot helpers', () => {
  it('unwraps Safe Links, Proofpoint v3 and Google redirects', () => {
    assert.strictEqual(unwrapUrl('https://eur02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa%3Fb%3D1&data=05'), 'https://evil.example/a?b=1');
    assert.strictEqual(unwrapUrl('https://urldefense.com/v3/__https://evil.example/x__;!!abc$'), 'https://evil.example/x');
    assert.strictEqual(unwrapUrl('https://www.google.com/url?q=https://evil.example/&sa=D'), 'https://evil.example/');
    assert.strictEqual(unwrapUrl('https://vermiculus.se/'), 'https://vermiculus.se/');
  });

  it('groups subdomains by organisation', () => {
    assert.strictEqual(orgDomain('bounce.mail.contoso.com'), 'contoso.com');
    assert.strictEqual(orgDomain('mail.contoso.co.uk'), 'contoso.co.uk');
  });

  it('finds brand names in domains the brand does not own, but not in its own', () => {
    assert.strictEqual(brandInForeignDomain('login.m365-kontoverifiering.com')?.name, 'Microsoft');
    assert.strictEqual(brandInForeignDomain('microsoftsupport.help')?.name, 'Microsoft');
    assert.strictEqual(brandInForeignDomain('swedbank-sakerhet.com')?.name, 'Swedbank');
    assert.strictEqual(brandInForeignDomain('login.microsoftonline.com'), null);
    assert.strictEqual(brandInForeignDomain('vermiculus.sharepoint.com'), null);
    assert.strictEqual(brandInForeignDomain('telia.se'), null);
  });

  it('typosquat check looks at every label, without flagging ordinary words', () => {
    assert.ok(HomoglyphDetector.evaluateDomain('login.micros0ft-update.com').isSuspicious);
    assert.ok(HomoglyphDetector.evaluateDomain('secure.paypa1.com').isSuspicious);
    assert.ok(!HomoglyphDetector.evaluateDomain('docs-share.net').isSuspicious, 'share is not chase');
    assert.ok(!HomoglyphDetector.evaluateDomain('outlook.office.com').isSuspicious);
  });

  it('link text: domains and URLs count, file names do not', () => {
    assert.strictEqual(shownDomain('https://vermiculus.sharepoint.com/storage'), 'vermiculus.sharepoint.com');
    assert.strictEqual(shownDomain('www.microsoft.com'), 'microsoft.com');
    assert.strictEqual(shownDomain('Avtal.docx'), null);
    assert.strictEqual(shownDomain('Open HubSpot'), null);
  });
});

describe('PhishPilot patterns seen in real reports', () => {
  it('Reply-To on a lookalike of the sender domain (g -> q) is PHISHING', async () => {
    const r = await score('replyto_lookalike_bec.eml');
    assert.strictEqual(r.headers.replyToLookalike, true);
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING');
  });

  it('a link to a fake SharePoint domain is at least SUSPICIOUS, even from an authenticated sender', async () => {
    const r = await score('fake_sharepoint_link.eml');
    assert.ok(r.fired.includes('Link Domain Uses a Brand Name'), r.fired.join(', '));
    assert.notStrictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE');
  });

  it('a link to free web hosting is flagged', async () => {
    const r = await score('free_hosting_link.eml');
    assert.ok(r.fired.includes('Link to Free Web Hosting'), r.fired.join(', '));
    assert.notStrictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE');
  });

  it('a newsletter failing DMARC under p=none is not phishing', async () => {
    const r = await score('legit_newsletter_dmarc_none.eml');
    assert.strictEqual(r.headers.dmarcAction, 'none');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'LEGITIMATE', `score ${r.breakdown.totalScore}: ${r.fired.join(', ')}`);
  });
});

describe('PhishPilot booking scam', () => {
  it('"restore your stay" from an unrelated domain to a random .cfd link is PHISHING', async () => {
    const r = await score('booking_restore_phish.eml');
    assert.strictEqual(r.breakdown.deterministicVerdict, 'PHISHING', r.fired.join(', '));
    for (const c of ['Link to a Throwaway-Looking Domain', 'Company Name Sent From an Unrelated Domain', 'Urgent or Coercive Language']) {
      assert.ok(r.fired.includes(c), `expected "${c}" in ${r.fired.join(', ')}`);
    }
  });
});
