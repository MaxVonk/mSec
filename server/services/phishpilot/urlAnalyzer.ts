import { ParsedEmail, UrlAnalysisResult, ReputationSource } from '../../types/phishpilot.js';
import { HomoglyphDetector } from './homoglyphDetector.js';
import { abusedTld, brandInForeignDomain, freeHostingOf, looksRandom, orgDomain, sameOrg, unwrapUrl } from './domainUtils.js';

export class UrlAnalyzerService {
  private static vtCache = new Map<string, ReputationSource>();

  public static async analyze(parsed: ParsedEmail): Promise<UrlAnalysisResult[]> {
    const links: NonNullable<ParsedEmail['links']> = parsed.links ?? parsed.urls.map(url => ({ url }));
    // Cap the number of links checked online; newsletters can carry hundreds.
    const checked = links.slice(0, 40);
    const results = await Promise.all(checked.map(l => this.analyzeSingleUrl(l.url, parsed.htmlBody, l)));
    return results.filter((r): r is UrlAnalysisResult => r !== null);
  }

  public static async analyzeSingleUrl(
    urlStr: string,
    _htmlBody: string = '',
    link: { url?: string; wrappedUrl?: string; text?: string; inAttachment?: string } = {}
  ): Promise<UrlAnalysisResult | null> {
    let urlObj: URL;
    try {
      urlObj = new URL(unwrapUrl(urlStr));
    } catch {
      return null;
    }
    const domain = urlObj.hostname.toLowerCase();
    const reputationSources: ReputationSource[] = [];

    // 1. Link text that shows one domain while the link goes to another ("https://microsoft.com" -> evil.xyz).
    let isDeceptive = false;
    const shownHost = shownDomain(link.text);
    if (shownHost && !sameOrg(shownHost, domain)) {
      isDeceptive = true;
      reputationSources.push({ source: 'Link Text Check', result: 'suspicious', detail: `Link text shows ${shownHost} but goes to ${domain}` });
    }

    // 2. Reputation feeds and domain age, in parallel.
    const [urlHausMalicious, vtSource, ageDays] = await Promise.all([
      this.checkUrlHaus(urlObj.href),
      this.checkVirusTotalUrl(urlObj.href),
      this.domainAgeDays(orgDomain(domain)),
    ]);
    reputationSources.push({
      source: 'URLHaus',
      result: urlHausMalicious ? 'malicious' : 'clean',
      detail: urlHausMalicious ? 'Flagged in URLHaus malware distribution database' : 'Not listed (absence is not proof of safety)'
    });
    if (vtSource) reputationSources.push(vtSource);

    // 3. Brand name inside a domain the brand doesn't own, and homoglyph/typosquat lookalikes.
    const brand = brandInForeignDomain(domain);
    if (brand) {
      reputationSources.push({ source: 'Brand Guard', result: 'suspicious', detail: `Uses the name ${brand.name} in a domain ${brand.name} doesn't own (${orgDomain(domain)})` });
    }
    const homoglyph = HomoglyphDetector.evaluateDomain(domain);
    if (homoglyph.isSuspicious) {
      reputationSources.push({ source: 'Homoglyph Guard', result: 'malicious', detail: homoglyph.explanation });
    }

    // A phishing keyword in a domain on a heavily abused top-level domain (secure-login.account-verify.xyz).
    const keywordOnAbusedTld = /(verify|secure|update|login|signin|account|banking|wallet|paypal|microsoft|apple|bankid|konto)/i.test(domain)
      && /\.(xyz|top|ru|cc|tk|ga|cf|gq|ml|buzz|icu|cyou|rest|sbs|cfd)$/i.test(domain);
    if (keywordOnAbusedTld) {
      reputationSources.push({ source: 'Domain Pattern', result: 'malicious', detail: `Phishing keyword in a domain on a frequently abused top-level domain (${domain})` });
    }

    const tld = abusedTld(domain);
    const random = looksRandom(domain);
    if (tld || random) {
      reputationSources.push({
        source: 'Domain Shape',
        result: tld && random ? 'malicious' : 'suspicious',
        detail: [random ? 'machine-generated looking name' : '', tld ? `frequently abused top-level domain .${tld}` : ''].filter(Boolean).join(', ') + ` (${domain})`
      });
    }

    const freeHosting = freeHostingOf(domain);
    if (freeHosting) {
      reputationSources.push({ source: 'Hosting Check', result: 'suspicious', detail: `Hosted on ${freeHosting}, a free web host often used for phishing pages` });
    }

    // 4. Links straight to an IP address are common for phishing pages.
    const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.startsWith('[');
    if (isIpHost) reputationSources.push({ source: 'Host Check', result: 'suspicious', detail: 'Link points to a bare IP address' });

    if (ageDays !== null) {
      reputationSources.push({
        source: 'RDAP Registration',
        result: ageDays < 30 ? 'suspicious' : 'clean',
        detail: `${orgDomain(domain)} was registered ${ageDays} day(s) ago`
      });
    }

    const vtMalicious = !!vtSource && (vtSource.maliciousCount ?? 0) > 0;
    const isMalicious = urlHausMalicious || vtMalicious || homoglyph.isSuspicious || keywordOnAbusedTld;

    return {
      url: urlObj.href,
      domain,
      domainAgeDays: ageDays,
      domainAgeSource: ageDays === null ? 'unknown' : 'rdap',
      isMalicious,
      isDeceptive,
      reputationSources,
      homoglyph: homoglyph.isSuspicious ? homoglyph : undefined,
      wrappedUrl: link.wrappedUrl,
      linkText: link.text,
      brandImpersonation: brand?.name,
      inAttachment: link.inAttachment,
      freeHosting: freeHosting ?? undefined,
      abusedTld: tld ?? undefined,
      looksRandom: random || undefined,
    };
  }

  private static ageCache = new Map<string, { days: number | null; at: number }>();

  /**
   * Days since the domain was registered, from RDAP (the registries' public successor to WHOIS).
   * null when unknown: the lookup failed or timed out, or the registry doesn't publish it.
   */
  public static async domainAgeDays(domain: string): Promise<number | null> {
    if (!domain || /^\d+(\.\d+){3}$/.test(domain) || process.env.PHISHPILOT_OFFLINE === '1') return null;
    const cached = this.ageCache.get(domain);
    if (cached && Date.now() - cached.at < 24 * 3600_000) return cached.days;
    let days: number | null = null;
    try {
      // rdap.org refuses requests without a User-Agent (HTTP 403), so send a plain one.
      const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
        headers: { Accept: 'application/rdap+json', 'User-Agent': 'mSec-PhishPilot/1.0' },
        signal: AbortSignal.timeout(3500)
      });
      if (res.ok) {
        const data = await res.json() as { events?: { eventAction?: string; eventDate?: string }[] };
        const reg = data.events?.find(e => e.eventAction === 'registration')?.eventDate;
        if (reg) {
          const t = Date.parse(reg);
          if (!isNaN(t)) days = Math.max(0, Math.floor((Date.now() - t) / 86400_000));
        }
      }
    } catch {
      // Unknown age; counted neither way.
    }
    if (this.ageCache.size > 5000) this.ageCache.clear();
    this.ageCache.set(domain, { days, at: Date.now() });
    return days;
  }

  private static async checkUrlHaus(url: string): Promise<boolean> {
    if (process.env.PHISHPILOT_OFFLINE === '1') return false;
    try {
      const formData = new URLSearchParams();
      formData.append('url', url);
      const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formData.toString(),
        signal: AbortSignal.timeout(3000)
      });
      if (res.ok) {
        const data = await res.json() as any;
        return data.query_status === 'ok';
      }
    } catch (e) {
      // Ignore network timeout
    }
    return false;
  }

  public static async checkVirusTotalUrl(url: string): Promise<ReputationSource | null> {
    const apiKey = process.env.VIRUSTOTAL_API_KEY;
    if (!apiKey || process.env.PHISHPILOT_OFFLINE === '1') {
      return null;
    }

    if (this.vtCache.has(url)) {
      return this.vtCache.get(url)!;
    }

    try {
      // VirusTotal URL identifier: base64 without padding '='
      const urlId = Buffer.from(url).toString('base64').replace(/=/g, '');
      const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: {
          'x-apikey': apiKey,
          'Accept': 'application/json'
        },
        signal: AbortSignal.timeout(4000)
      });

      if (res.ok) {
        const data = await res.json() as any;
        const stats = data.data?.attributes?.last_analysis_stats || {};
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        const total = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);

        const rep: ReputationSource = {
          source: 'VirusTotal v3',
          result: malicious > 0 ? 'malicious' : (suspicious > 0 ? 'suspicious' : 'clean'),
          detail: `${malicious}/${total || 70} security vendors flagged this URL`,
          maliciousCount: malicious,
          totalEngines: total
        };

        this.vtCache.set(url, rep);
        return rep;
      }
    } catch (e) {
      // VT error
    }
    return null;
  }
}

/** File types that look like a TLD in link text ("Avtal.docx", "report.pdf"). */
const FILE_EXTS = new Set(['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'pdf', 'txt', 'csv', 'zip', 'rar', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'html', 'htm', 'aspx', 'php', 'msg', 'eml', 'one', 'mp4', 'mov']);

/** The domain a link's visible text shows, if the text is (or starts with) a URL or a domain. */
export function shownDomain(text: string | undefined): string | null {
  const t = (text ?? '').trim();
  const m = t.match(/^(?:https?:\/\/)?(?:www\.)?((?:[a-z0-9-]+\.)+([a-z]{2,}))(?:[/:?#]\S*)?$/i);
  if (!m) return null;
  const hasScheme = /^(https?:\/\/|www\.)/i.test(t);
  if (!hasScheme && FILE_EXTS.has(m[2].toLowerCase())) return null;
  return m[1].toLowerCase();
}
