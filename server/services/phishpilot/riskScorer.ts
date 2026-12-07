import {
  RiskScoreBreakdown,
  RiskScoreItem,
  HeaderAnalysisResult,
  UrlAnalysisResult,
  AttachmentAnalysisResult,
  QrCodeAnalysisResult,
  PhishPilotVerdict,
  ParsedEmail,
  MicrosoftSecurityEnrichment
} from '../../types/phishpilot.js';
import { isAttackSimulationDomain, brandClaimedIn, brandInForeignDomain, displayName, emailDomain, isAnyBrandDomain, isBrandDomain, isFreeMail, orgDomain, orgNameMismatch, relatedOrg } from './domainUtils.js';

/** Mailing services whose tracking and unsubscribe links appear in legitimate bulk mail. */
const MAILING_SERVICES = [
  'sendgrid.net', 'mailchimp.com', 'list-manage.com', 'mcsv.net', 'hubspotemail.net', 'hs-sites.com', 'hs-sales-engage.com', 'mailgun.org',
  'sparkpostmail.com', 'amazonses.com', 'exacttarget.com', 'mktomail.com', 'apsis.one', 'rule.se', 'rule.io', 'createsend.com', 'cmail19.com',
  'cmail20.com', 'sendibt2.com', 'sendibt3.com', 'mailinblue.com', 'brevo.com', 'activehosted.com', 'emlnk9.com', 'eomail8.com',
  'eocampaign1.com', 'marketingusercontent.com', 'dynamics.com', 'qualtrics.com', 'lumacdn.com', 'brxcdn.com', 'bwz.se', 'lm-mail-6.com',
  'emarsys.net', 'klaviyo.com', 'sailthru.com', 'returnpath.net', 'ctmail.com', 'getresponse.com', 'mailerlite.com', 'mlsend.com',
];

/** At or above: SUSPICIOUS. */
export const SUSPICIOUS_AT = 25;
/** At or above: PHISHING. Critical findings make it PHISHING regardless. */
export const PHISHING_AT = 60;

// Phrases in English and Swedish. Matched on the visible text, never on link targets.
const URGENT = [
  /\burgent\b/i, /\bimmediately\b/i, /action required/i, /within (24|48) hours/i, /account (will be |has been )?(suspended|locked|disabled|closed)/i,
  /final (notice|warning|reminder)/i, /expires? today/i, /last chance/i, /verify (now|immediately)/i,
  /brådskande/i, /omedelbart/i, /omgående/i, /inom (24|48) timmar/i, /sista påminnelse/i, /löper ut/i, /går ut (idag|i dag)/i,
  /(spärras|spärrat|spärrad|stängs av|avstängt|inaktiveras)/i, /åtgärd krävs/i, /snarast/i,
  /(restore|reactivate|re-?confirm|verify)\b[^.\n]{0,30}\b(booking|reservation|stay)/i, /(booking|reservation|stay) (will be |has been |is )?(cancel+ed|cancel+ation|on hold|suspended)/i,
  /(bekräfta|återställ|aktivera)[^.\n]{0,30}(bokning|reservation|vistelse)/i, /bokning(en)? (kommer att )?(avbokas|makuleras|annulleras)/i,
];
const CREDENTIALS = [
  /\bpassword\b/i, /\bpasscode\b/i, /\blog ?in\b/i, /\bsign in\b/i, /\bcredentials?\b/i, /verify your (account|identity|email|mailbox)/i,
  /confirm your (account|identity|details|mailbox)/i, /\b(mfa|2fa|two-factor)\b/i, /\bssn\b|social security/i, /credit card|bank account/i,
  /lösenord/i, /inloggning/i, /logga in/i, /verifiera (ditt|din|dina)/i, /bekräfta (ditt konto|din identitet|dina uppgifter)/i, /\bbankid\b/i,
  /personnummer/i, /kortnummer/i, /(konto|användar)uppgifter/i,
];
const PAYMENT = [
  /wire transfer/i, /bank (details|account) (has |have )?(changed|updated)/i, /new bank account/i, /(buy|purchase|get me|send me)[^.\n]{0,40}gift ?cards?/i, /overdue invoice|invoice (is )?overdue/i,
  /nytt (konto|bankgiro|plusgiro)nummer/i, /ändrade bankuppgifter/i, /(köp|köpa|skaffa|skicka)[^.\n]{0,40}presentkort/i, /förfallen faktura|faktura(n)? har förfallit/i, /utebliven betalning/i,
];

function matchesAny(text: string, patterns: RegExp[]): string | null {
  for (const p of patterns) {
    const m = text.match(p);
    if (m) return m[0];
  }
  return null;
}

export class RiskScorerService {
  public static analyze(
    parsed: ParsedEmail,
    headerAnalysis: HeaderAnalysisResult,
    urlAnalysis: UrlAnalysisResult[],
    attachmentAnalysis: AttachmentAnalysisResult[],
    microsoftEnrichment?: MicrosoftSecurityEnrichment,
    qrCodeAnalysis: QrCodeAnalysisResult[] = []
  ): RiskScoreBreakdown {
    const items: RiskScoreItem[] = [];
    const add = (condition: string, points: number, triggered: boolean, detail: string, critical = false) =>
      items.push({ condition, points, triggered, detail, ...(critical ? { critical: true } : {}) });

    const fromDomain = emailDomain(parsed.from);
    const fromName = displayName(parsed.from);

    // 1. Authentication. Only results from the receiving mail system count; see HeaderAnalyzer.
    const compauth = headerAnalysis.compauth?.result;
    add('Microsoft Composite Authentication Failure', 35, compauth === 'fail',
      compauth ? `compauth=${compauth}${headerAnalysis.compauth?.reason ? ` (reason ${headerAnalysis.compauth.reason})` : ''}: Exchange Online could not verify that the sender is who it claims to be` : 'No Microsoft compauth result in the headers');
    add('Microsoft Composite Authentication Soft Failure', 15, compauth === 'softfail', `compauth=${compauth ?? 'n/a'}`);

    const spf = headerAnalysis.spf.result;
    add('SPF Authentication Failure', 15, spf === 'fail', headerAnalysis.spf.detail || `SPF status: ${spf}`);
    add('SPF Soft Failure', 8, spf === 'softfail', `SPF status: ${spf}`);
    add('DKIM Signature Failure', 10, headerAnalysis.dkim.result === 'fail', headerAnalysis.dkim.detail || `DKIM status: ${headerAnalysis.dkim.result}`);
    // With p=none the domain owner asks receivers to do nothing on failure, and mailing services often
    // fail alignment for such domains: a weaker signal than a failure the owner wants enforced.
    const dmarcFailed = headerAnalysis.dmarc.result === 'fail';
    const dmarcEnforced = !headerAnalysis.dmarcAction || headerAnalysis.dmarcAction !== 'none';
    add('DMARC Policy Failure', dmarcEnforced ? 25 : 10, dmarcFailed,
      dmarcFailed && !dmarcEnforced
        ? `DMARC failed, but the sender's policy is p=none (not enforced). ${headerAnalysis.dmarc.detail ?? ''}`
        : headerAnalysis.dmarc.detail || `DMARC status: ${headerAnalysis.dmarc.result}`);

    add('Reply-To Is a Lookalike of the Sender Domain', 40, !!headerAnalysis.replyToLookalike,
      headerAnalysis.replyToLookalike ? `Replies go to ${emailDomain(parsed.replyTo)}, which imitates ${fromDomain}` : 'Reply-To does not imitate the sender domain', true);
    add('Reply-To Header Mismatch', 15, headerAnalysis.replyToMismatch,
      headerAnalysis.replyToMismatch ? `Replies go to ${parsed.replyTo}, not the sender's domain ${fromDomain}` : 'Reply-To matches sender domain');
    // Mailing services legitimately use their own bounce domains, so this weighs little.
    add('Return-Path Mismatch', 5, headerAnalysis.returnPathMismatch,
      headerAnalysis.returnPathMismatch ? `Return-Path differs from sender domain: ${parsed.returnPath}` : 'Return-Path matches sender domain');

    // Mail from outside is always checked by the receiving mail system, which records the result in
    // Authentication-Results. Internal mail is marked by Exchange instead (X-MS-Exchange-Organization-AuthAs).
    // A message with neither never went through normal delivery: it was injected or its headers were stripped,
    // so nothing proves the sender is who it says.
    const h = parsed.headersMap;
    const unverified = !!fromDomain && !h['authentication-results'] && !h['arc-authentication-results']
      && !/internal/i.test(h['x-ms-exchange-organization-authas'] ?? '');
    add('Sender Could Not Be Verified', 20, unverified,
      unverified ? `No authentication results for ${fromDomain}: the message did not pass through normal mail delivery, so the sender cannot be confirmed` : 'Sender authentication was checked on delivery');

    // 2. Sender identity: display names and domains that claim a brand.
    const claimed = brandClaimedIn(fromName);
    const brandSpoof = !!(claimed && fromDomain && !isBrandDomain(claimed, fromDomain));
    add('Sender Name Impersonates a Brand', 35, brandSpoof,
      brandSpoof ? `Display name "${fromName}" claims to be ${claimed!.name}, but the mail comes from ${fromDomain}` : 'Display name does not claim a brand it is not sent from');

    const nameAddress = fromName.match(/[^\s@"<>]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    const nameAddressMismatch = !!(nameAddress && fromDomain && orgDomain(nameAddress[1]) !== orgDomain(fromDomain));
    add('Display Name Shows a Different Address', 20, nameAddressMismatch,
      nameAddressMismatch ? `Display name shows ${nameAddress![0]} but the mail comes from ${fromDomain}` : 'No conflicting address in the display name');

    // "Embassy Hotel" <biorpin@biorpin.com>: a company name that appears nowhere in the sending domain.
    const nameMismatch = !claimed && !!fromDomain && orgNameMismatch(fromName, fromDomain);
    const freeMail = !!fromDomain && isFreeMail(fromDomain);
    add('Company Name Sent From an Unrelated Domain', freeMail ? 20 : 15, nameMismatch,
      nameMismatch ? `"${fromName}" writes from ${fromDomain}${freeMail ? ', a consumer mail service' : ''}` : 'Sender name fits the sending domain');

    const senderBrand = fromDomain ? brandInForeignDomain(fromDomain) : null;
    add('Sender Domain Uses a Brand Name', 25, !!senderBrand,
      senderBrand ? `${fromDomain} contains the name ${senderBrand.name} but is not a ${senderBrand.name} domain` : 'Sender domain does not borrow a brand name');

    const senderAge = headerAnalysis.senderDomainAgeDays;
    add('Newly Registered Sender Domain (<30 days)', 25, senderAge !== undefined && senderAge !== null && senderAge < 30,
      senderAge !== undefined && senderAge !== null ? `${fromDomain} registered ${senderAge} day(s) ago` : 'Sender domain age unknown');
    add('Recently Registered Sender Domain (30-89 days)', 10, senderAge !== undefined && senderAge !== null && senderAge >= 30 && senderAge < 90,
      senderAge !== undefined && senderAge !== null ? `${fromDomain} registered ${senderAge} day(s) ago` : 'Sender domain age unknown');

    // 3. Content, English and Swedish, on visible text with links removed. Ordinary mail says "log in" and
    //    "urgent" too, so these weigh less when the sender is fully authenticated (DMARC pass, and
    //    Microsoft's compauth didn't fail); brand and link checks still catch attacker-owned domains.
    const authenticated = headerAnalysis.dmarc.result === 'pass' && compauth !== 'fail' && compauth !== 'softfail';
    const text = `${parsed.subject}\n${parsed.visibleText ?? `${parsed.plainTextBody}\n${parsed.htmlBody.replace(/<[^>]+>/g, ' ')}`}`.replace(/https?:\/\/\S+/g, ' ');
    const urgent = matchesAny(text, URGENT);
    add('Urgent or Coercive Language', authenticated ? 5 : 10, !!urgent, urgent ? `Found "${urgent}"` : 'No urgency or threat phrases found');
    const cred = matchesAny(text, CREDENTIALS);
    add('Credential Harvesting Language', authenticated ? 10 : 15, !!cred, cred ? `Found "${cred}"` : 'No requests for passwords or account details found');
    const pay = matchesAny(text, PAYMENT);
    add('Payment or Bank Detail Request', 10, !!pay, pay ? `Found "${pay}"` : 'No payment or bank-detail requests found');

    // 4. Links (real destinations; Safe Links are unwrapped by the parser).
    const malUrl = urlAnalysis.find(u => u.isMalicious);
    add('Known Malicious or Lookalike URL', 50, !!malUrl,
      malUrl ? `${malUrl.domain}: ${malUrl.reputationSources.filter(r => r.result === 'malicious').map(r => r.detail || r.source).join('; ') || 'flagged'}` : 'No links flagged by threat feeds or lookalike checks', true);

    // Microsoft Attack Simulation Training: a simulated phish. Reporting it is exactly right.
    const simUrl = urlAnalysis.find(u => isAttackSimulationDomain(u.domain));
    add('Phishing Simulation Link', 60, !!simUrl,
      simUrl ? `${orgDomain(simUrl.domain)} is a Microsoft Attack Simulation Training domain: this is a phishing simulation` : 'No phishing-simulation links', true);

    const brandUrl = urlAnalysis.find(u => u.brandImpersonation);
    add('Link Domain Uses a Brand Name', 35, !!brandUrl,
      brandUrl ? `${brandUrl.domain} uses the name ${brandUrl.brandImpersonation} but is not a ${brandUrl.brandImpersonation} domain` : 'No links to domains borrowing a brand name');

    const youngUrl = urlAnalysis.find(u => u.domainAgeDays !== null && u.domainAgeDays < 30);
    add('Newly Registered Link Domain (<30 days)', 25, !!youngUrl,
      youngUrl ? `${orgDomain(youngUrl.domain)} registered ${youngUrl.domainAgeDays} day(s) ago` : 'No links to domains known to be younger than 30 days');
    const recentUrl = !youngUrl && urlAnalysis.find(u => u.domainAgeDays !== null && u.domainAgeDays < 90);
    add('Recently Registered Link Domain (30-89 days)', 10, !!recentUrl,
      recentUrl ? `${orgDomain(recentUrl.domain)} registered ${recentUrl.domainAgeDays} day(s) ago` : 'No links to domains younger than 90 days');

    const deceptive = urlAnalysis.find(u => u.isDeceptive
      && !MAILING_SERVICES.includes(orgDomain(u.domain))
      && !(fromDomain && relatedOrg(u.domain, fromDomain)));
    add('Display URL Deception', 20, !!deceptive,
      deceptive ? `Link text "${deceptive.linkText}" leads to ${deceptive.domain}` : 'Link texts match their destinations');

    // Throwaway domains: machine-generated names and cheap, abused top-level domains (g3v7x4r8n2km.cfd).
    const randomOnAbused = urlAnalysis.find(u => u.looksRandom && u.abusedTld);
    const throwaway = randomOnAbused ?? urlAnalysis.find(u => u.looksRandom || u.abusedTld);
    add('Link to a Throwaway-Looking Domain', randomOnAbused ? 40 : 15, !!throwaway,
      throwaway ? `${throwaway.domain}: ${throwaway.reputationSources.find(r => r.source === 'Domain Shape')?.detail ?? ''}` : 'No links to random-looking or abused-TLD domains',
      !!randomOnAbused);

    const freeHost = urlAnalysis.find(u => u.freeHosting);
    add('Link to Free Web Hosting', 25, !!freeHost,
      freeHost ? `${freeHost.domain} is on ${freeHost.freeHosting}, where anyone can publish a page` : 'No links to free web hosting');

    // A link disguised as another site in a mail asking you to log in is the textbook credential phish.
    add('Credential Request With a Disguised Link', 30, !!deceptive && !!cred,
      deceptive && cred ? `Asks you to log in ("${cred}") through a link that shows ${deceptive.linkText} but leads to ${deceptive.domain}` : 'No disguised login link', true);

    const ipUrl = urlAnalysis.find(u => /^\d{1,3}(\.\d{1,3}){3}$/.test(u.domain));
    add('Link to a Bare IP Address', 15, !!ipUrl, ipUrl ? ipUrl.url : 'No links to IP addresses');

    // Asks for credentials, and none of its links go to the sender's own domain: the "log in here" link
    // leads somewhere else. Links to well-known services and mailing-service tracking don't count.
    const bodyLinks = urlAnalysis.filter(u => !u.inAttachment);
    const isNeutral = (host: string) => isAnyBrandDomain(host) || MAILING_SERVICES.includes(orgDomain(host));
    const linksAway = !!fromDomain && bodyLinks.length > 0
      && !bodyLinks.some(u => relatedOrg(u.domain, fromDomain))
      && bodyLinks.some(u => !isNeutral(u.domain));
    add('Credential Request Linking Away From Sender', 15, !!cred && linksAway && !malUrl,
      linksAway
        ? `Asks for credentials and links only to other domains (${[...new Set(bodyLinks.map(u => orgDomain(u.domain)))].join(', ')})`
        : 'Links go to the sender\'s own domain or well-known services');

    // A mail that claims to come from a well-known brand's own domain (notifications@github.com) but isn't
    // authenticated, and whose links lead to unrelated domains: the sender address is forged.
    const brandSenderLinksAway = !!fromDomain && isAnyBrandDomain(fromDomain) && !authenticated && linksAway;
    add('Brand Sender Address With Links Elsewhere', 25, brandSenderLinksAway,
      brandSenderLinksAway
        ? `Claims to be from ${fromDomain} without passing authentication, but links to ${[...new Set(bodyLinks.filter(u => !isNeutral(u.domain)).map(u => orgDomain(u.domain)))].join(', ')}`
        : 'No unauthenticated brand sender linking elsewhere');

    // 5. Attachments.
    const malAtt = attachmentAnalysis.find(a => a.isMalicious);
    add('Malicious Attachment or Login Form in Attachment', 50, !!malAtt,
      malAtt ? `${malAtt.filename}: ${malAtt.reputationSources.filter(r => r.result === 'malicious').map(r => r.detail).join('; ')}` : 'No malicious attachments found', true);
    const htmlAtt = attachmentAnalysis.find(a => a.isHtmlLike);
    add('HTML or SVG Attachment', 25, !!htmlAtt,
      htmlAtt ? `${htmlAtt.filename} opens in a web browser; legitimate senders rarely attach web pages` : 'No HTML or SVG attachments');
    const dangerous = attachmentAnalysis.find(a => a.isSuspiciousExtension);
    add('Dangerous File Extension', 25, !!dangerous, dangerous ? `${dangerous.filename}` : 'Standard file formats only');
    add('Password-Protected Archive', 10, attachmentAnalysis.some(a => a.isPasswordProtected),
      attachmentAnalysis.some(a => a.isPasswordProtected) ? 'Encrypted archive hides its contents from scanning' : 'No encrypted archives');

    // 6. Microsoft signals.
    if (microsoftEnrichment) {
      const impersonation = !!microsoftEnrichment.senderEntraStatus?.impersonationDetected;
      add('Microsoft Entra VIP / Executive Impersonation', 30, impersonation,
        impersonation ? microsoftEnrichment.senderEntraStatus?.riskDetail || 'External sender claims an executive identity' : 'No executive impersonation detected');

      const mdti = microsoftEnrichment.defenderTiResults?.verdict === 'malicious';
      add('Microsoft Defender TI Malicious Domain', 50, mdti,
        mdti ? `Defender Threat Intelligence flagged ${microsoftEnrichment.defenderTiResults?.checkedDomain}` : 'No Defender TI verdict against the links', true);

      const scl = microsoftEnrichment.eopDeliveryStatus?.spamConfidenceLevel;
      const highScl = scl !== undefined && scl >= 5;
      add('Exchange EOP Spam/Phish Verdict (SCL >= 5)', 25, highScl,
        scl !== undefined ? `Exchange Online SCL is ${scl}${highScl ? `: ${microsoftEnrichment.eopDeliveryStatus?.verdictDescription}` : ''}` : 'No Exchange SCL header present');
    }

    // 7. QR codes.
    const hasQr = qrCodeAnalysis.length > 0;
    const malQr = qrCodeAnalysis.some(q => q.isMalicious);
    add('Quishing / Embedded QR Code Vector', malQr ? 50 : 25, hasQr,
      hasQr ? `QR code pointing to: ${qrCodeAnalysis.map(q => q.decodedUrl).join(', ')}` : 'No embedded QR codes detected', malQr);

    const totalScore = items.filter(i => i.triggered).reduce((acc, i) => acc + i.points, 0);
    const maxPossible = items.reduce((acc, i) => acc + i.points, 0);
    const critical = items.some(i => i.triggered && i.critical);

    let deterministicVerdict: PhishPilotVerdict = 'LEGITIMATE';
    if (critical || totalScore >= PHISHING_AT) deterministicVerdict = 'PHISHING';
    else if (totalScore >= SUSPICIOUS_AT) deterministicVerdict = 'SUSPICIOUS';

    return { totalScore, maxPossible, items, deterministicVerdict };
  }
}
