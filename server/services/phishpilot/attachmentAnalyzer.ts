import crypto from 'crypto';
import { ParsedEmail, AttachmentAnalysisResult, ReputationSource } from '../../types/phishpilot.js';
import { hasCredentialForm } from './domainUtils.js';

export class AttachmentAnalyzerService {
  private static DANGEROUS_EXTS = [
    '.exe', '.scr', '.js', '.jse', '.vbs', '.vbe', '.ps1', '.bat', '.cmd', '.hta', '.wsf', '.wsh', '.iso', '.img', '.vhd', '.vhdx',
    '.lnk', '.pif', '.msi', '.msix', '.appx', '.jar', '.com', '.cpl', '.reg', '.one', '.xll', '.docm', '.xlsm', '.pptm', '.dotm', '.xlam',
    '.chm', '.url', '.library-ms', '.svgz'
  ];
  /** Files a browser opens: links and forms inside them are live. Common for credential phishing. */
  private static HTML_LIKE_EXTS = ['.html', '.htm', '.xhtml', '.shtml', '.svg', '.mht', '.mhtml'];
  private static vtCache = new Map<string, ReputationSource>();

  public static async analyze(parsed: ParsedEmail): Promise<AttachmentAnalysisResult[]> {
    const results: AttachmentAnalysisResult[] = [];

    for (const att of parsed.attachments) {
      const md5 = crypto.createHash('md5').update(att.content).digest('hex');
      const sha256 = crypto.createHash('sha256').update(att.content).digest('hex');
      
      const ext = att.filename.slice((att.filename.lastIndexOf(".") - 1 >>> 0) + 2).toLowerCase();
      const isHtmlLike = this.HTML_LIKE_EXTS.includes(`.${ext}`) || /text\/html|image\/svg/i.test(att.mimeType);
      // Double extensions such as invoice.pdf.html or scan.pdf.exe.
      const doubleExt = /\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]+$/i.test(att.filename);
      const isSuspiciousExtension = this.DANGEROUS_EXTS.includes(`.${ext}`) || (doubleExt && (isHtmlLike || this.DANGEROUS_EXTS.includes(`.${ext}`)));
      const attText = isHtmlLike ? att.content.toString('utf8') : '';
      const credentialForm = isHtmlLike && hasCredentialForm(attText);
      // Script that redirects or rebuilds the page (atob/unescape/location) is typical for HTML smuggling.
      const smuggling = isHtmlLike && /(atob\(|unescape\(|window\.location|document\.write\(|fromCharCode)/i.test(attText);

      // Basic heuristic for password protected ZIP (checking header)
      let isPasswordProtected = false;
      if (att.mimeType === 'application/zip' || ext === 'zip') {
        if (att.content.length > 6) {
          const generalPurposeBitFlag = att.content.readUInt16LE(6);
          if ((generalPurposeBitFlag & 1) !== 0) {
            isPasswordProtected = true;
          }
        }
      }

      const reputationSources: ReputationSource[] = [
        {
          source: 'Extension Guard',
          result: isSuspiciousExtension ? 'suspicious' : isHtmlLike ? 'suspicious' : 'clean',
          detail: isSuspiciousExtension
            ? `Executable, script or disguised file type (${att.filename})`
            : isHtmlLike
              ? `Opens in a web browser (.${ext}); links and forms in it are live`
              : 'Standard document/media extension'
        }
      ];
      if (credentialForm) {
        reputationSources.push({ source: 'Form Inspector', result: 'malicious', detail: 'Contains a password field or login form' });
      }
      if (smuggling) {
        reputationSources.push({ source: 'Script Inspector', result: 'suspicious', detail: 'Contains script that decodes or redirects (HTML smuggling pattern)' });
      }

      // Check VirusTotal File Hash API
      const vtResult = await this.checkVirusTotalHash(sha256);
      if (vtResult) {
        reputationSources.push(vtResult);
      }

      const vtMalicious = vtResult ? (vtResult.maliciousCount !== undefined && vtResult.maliciousCount > 0) : false;
      const isMalicious = vtMalicious || credentialForm;

      results.push({
        filename: att.filename,
        mimeType: att.mimeType,
        size: att.size,
        md5,
        sha256,
        isSuspiciousExtension,
        isPasswordProtected,
        isMalicious,
        reputationSources,
        hasCredentialForm: credentialForm,
        isHtmlLike
      });
    }

    return results;
  }

  public static async checkVirusTotalHash(sha256: string): Promise<ReputationSource | null> {
    const apiKey = process.env.VIRUSTOTAL_API_KEY;
    if (!apiKey || process.env.PHISHPILOT_OFFLINE === '1') {
      return null;
    }

    if (this.vtCache.has(sha256)) {
      return this.vtCache.get(sha256)!;
    }

    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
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
          detail: `${malicious}/${total || 70} security vendors flagged this file hash`,
          maliciousCount: malicious,
          totalEngines: total
        };

        this.vtCache.set(sha256, rep);
        return rep;
      }
    } catch (e) {
      // Ignore VT failure
    }
    return null;
  }
}
