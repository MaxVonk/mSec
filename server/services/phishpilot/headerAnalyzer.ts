import dns from 'node:dns/promises';
import { ParsedEmail, HeaderAnalysisResult, HeaderCheck, DnsAuthDetails } from '../../types/phishpilot.js';
import { emailDomain, isLookalikeOf, orgDomain, sameOrg } from './domainUtils.js';
import { UrlAnalyzerService } from './urlAnalyzer.js';

export class HeaderAnalyzerService {
  public static async analyze(parsed: ParsedEmail): Promise<HeaderAnalysisResult> {
    // The topmost Authentication-Results header is the one our own mail system added (see EmailParser).
    const authResults = parsed.headersMap['authentication-results'] || '';

    // 1. Gateway header results. These are the only source of pass/fail: a DNS record merely existing
    //    says nothing about whether this message passed, so DNS lookups below are informational only.
    let gatewaySpf = this.extractAuthResult(authResults, 'spf');
    let gatewayDkim = this.extractAuthResult(authResults, 'dkim');
    let gatewayDmarc = this.extractAuthResult(authResults, 'dmarc');
    let compauth: HeaderAnalysisResult['compauth'] = authResults ? { result: this.extractAuthResult(authResults, 'compauth') } : undefined;
    const reasonMatch = authResults.match(/compauth=\w+\s+reason=(\d+)/i);
    if (compauth && reasonMatch) compauth.reason = reasonMatch[1];
    if (compauth?.result === 'unknown') compauth = undefined;

    const fromDomain = emailDomain(parsed.from);

    // If the email was forwarded by an internal employee, the reporter's own SPF/DKIM must not be credited
    // to the external sender.
    if (parsed.isForwarded && parsed.forwardedBy) {
      const reporterDomain = emailDomain(parsed.forwardedBy);
      if (reporterDomain && fromDomain && !sameOrg(reporterDomain, fromDomain)) {
        gatewaySpf = 'unknown';
        gatewayDkim = 'unknown';
        gatewayDmarc = 'unknown';
        compauth = undefined;
      }
    }

    // Mismatches are judged per organisation, so bounce.contoso.com is the same sender as contoso.com.
    const replyToDomain = emailDomain(parsed.replyTo);
    const replyToMismatch = !!(fromDomain && replyToDomain && !sameOrg(fromDomain, replyToDomain));
    const replyToLookalike = !!(replyToMismatch && fromDomain && replyToDomain && isLookalikeOf(fromDomain, replyToDomain));
    const returnPathDomain = emailDomain(parsed.returnPath);
    const returnPathMismatch = !!(fromDomain && returnPathDomain && !sameOrg(fromDomain, returnPathDomain));

    const received = parsed.receivedHeaders ?? (parsed.headersMap['received'] ? [parsed.headersMap['received']] : []);
    const originIps: string[] = [];
    for (const value of received) {
      for (const m of value.matchAll(/[[(](\d{1,3}(?:\.\d{1,3}){3})[\])]/g)) originIps.push(m[1]);
    }

    // 2. Live DNS lookups: shown in the report as context, never turned into a pass.
    const targetDomain = fromDomain || returnPathDomain;
    const dnsAuth: DnsAuthDetails = {};
    let senderDomainAgeDays: number | null = null;
    let spfDetail = `SPF result from the receiving mail system: ${gatewaySpf}`;
    let dkimDetail = `DKIM result from the receiving mail system: ${gatewayDkim}`;
    let dmarcDetail = `DMARC result from the receiving mail system: ${gatewayDmarc}`;
    if (!authResults) {
      const note = ' (no Authentication-Results header: the message was not checked by a receiving mail system, or the header was stripped)';
      spfDetail += note;
      dkimDetail += note;
      dmarcDetail += note;
    }

    if (targetDomain) {
      const [liveSpf, liveDmarc, ageDays] = await Promise.all([
        this.resolveLiveSpf(targetDomain),
        this.resolveLiveDmarc(targetDomain),
        UrlAnalyzerService.domainAgeDays(orgDomain(targetDomain)),
      ]);
      senderDomainAgeDays = ageDays;
      if (liveSpf) {
        dnsAuth.spfRecord = liveSpf;
        spfDetail += ` (published SPF record: "${liveSpf.slice(0, 80)}")`;
      }
      if (liveDmarc) {
        dnsAuth.dmarcRecord = liveDmarc;
        const policyMatch = liveDmarc.match(/p=([a-zA-Z0-9_-]+)/);
        dnsAuth.dmarcPolicy = policyMatch ? policyMatch[1].toLowerCase() : 'none';
        dnsAuth.dmarcAlignment = returnPathMismatch ? 'unaligned' : 'aligned';
        dmarcDetail += ` (published DMARC policy p=${dnsAuth.dmarcPolicy})`;
      } else {
        dnsAuth.dmarcAlignment = 'none';
        dmarcDetail += ` (${targetDomain} publishes no DMARC policy)`;
      }

      const dkimSig = parsed.headersMap['dkim-signature'];
      const sMatch = dkimSig?.match(/s=([a-zA-Z0-9._-]+)/i);
      const dMatch = dkimSig?.match(/d=([a-zA-Z0-9._-]+)/i);
      if (sMatch && dMatch) {
        dnsAuth.dkimSelector = sMatch[1];
        dnsAuth.dkimDomain = dMatch[1];
        dnsAuth.dkimKeyFound = await this.resolveLiveDkim(dMatch[1], sMatch[1]);
        if (fromDomain && !sameOrg(dMatch[1], fromDomain)) dkimDetail += ` (signed by ${dMatch[1]}, not the sender's domain ${fromDomain})`;
      }
    }

    if (compauth) {
      dmarcDetail += ` | Microsoft composite authentication: ${compauth.result}${compauth.reason ? ` (reason ${compauth.reason})` : ''}`;
    }

    const spf: HeaderCheck = { name: 'SPF', result: gatewaySpf, detail: spfDetail, dnsRecord: dnsAuth.spfRecord };
    const dkim: HeaderCheck = {
      name: 'DKIM',
      result: gatewayDkim,
      detail: dkimDetail,
      dnsRecord: dnsAuth.dkimSelector ? `${dnsAuth.dkimSelector}._domainkey.${dnsAuth.dkimDomain}` : undefined,
    };
    const dmarc: HeaderCheck = { name: 'DMARC', result: gatewayDmarc, detail: dmarcDetail, dnsRecord: dnsAuth.dmarcRecord };

    return {
      spf,
      dkim,
      dmarc,
      replyToMismatch,
      returnPathMismatch,
      receivedHops: received.length,
      originIps: Array.from(new Set(originIps)),
      checks: [spf, dkim, dmarc],
      dnsAuth,
      compauth,
      senderDomainAgeDays,
      replyToLookalike,
      dmarcAction: authResults.match(/dmarc=fail\s+action=([\w.]+)/i)?.[1]?.toLowerCase(),
    };
  }

  public static async resolveLiveSpf(domain: string): Promise<string | null> {
    try {
      const records = await dns.resolveTxt(domain);
      const joined = records.map(chunk => chunk.join(''));
      const spf = joined.find(r => r.startsWith('v=spf1'));
      return spf || null;
    } catch {
      return null;
    }
  }

  public static async resolveLiveDmarc(domain: string): Promise<string | null> {
    try {
      const records = await dns.resolveTxt(`_dmarc.${domain}`);
      const joined = records.map(chunk => chunk.join(''));
      const dmarc = joined.find(r => r.startsWith('v=DMARC1'));
      return dmarc || null;
    } catch {
      return null;
    }
  }

  public static async resolveLiveDkim(domain: string, selector: string): Promise<boolean> {
    try {
      const records = await dns.resolveTxt(`${selector}._domainkey.${domain}`);
      const joined = records.map(chunk => chunk.join(''));
      return joined.some(r => r.includes('p='));
    } catch {
      return false;
    }
  }

  /**
   * Reads e.g. "spf=softfail" from Authentication-Results. temperror counts as unknown; permerror
   * (a broken record) counts as fail, since a message from such a domain can't be authenticated.
   */
  private static extractAuthResult(header: string, mechanism: string): 'pass' | 'fail' | 'softfail' | 'none' | 'unknown' {
    const match = header.match(new RegExp(`(?:^|[\\s;])${mechanism}=(\\w+)`, 'i'));
    if (!match) return 'unknown';
    const val = match[1].toLowerCase();
    if (val === 'pass' || val === 'fail' || val === 'softfail' || val === 'none') return val;
    if (val === 'permerror' || val === 'hardfail') return 'fail';
    if (val === 'bestguesspass') return 'none';
    return 'unknown';
  }
}
