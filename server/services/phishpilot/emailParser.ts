import { simpleParser, ParsedMail } from 'mailparser';
import { ParsedEmail } from '../../types/phishpilot.js';
import { extractLinks, htmlToText } from './domainUtils.js';

/** Attachment types that browsers render, so links and forms inside them are live. */
const HTML_LIKE = /\.(html?|xhtml|shtml|svg|mht|mhtml)$/i;

export class EmailParserService {
  public static async parse(emlContent: string | Buffer): Promise<ParsedEmail> {
    const parsed: ParsedMail = await simpleParser(emlContent);
    
    const getHeaderString = (val: any): string => {
      if (!val) return '';
      if (typeof val === 'string') return val;
      if (typeof val.text === 'string') return val.text;
      if (typeof val.value === 'string') return val.value;
      if (Array.isArray(val.value)) {
        return val.value.map((v: any) => v.address || v.text || v.name || String(v)).join(', ');
      }
      return String(val);
    };

    const headersMap: Record<string, string> = {};
    parsed.headers.forEach((value, key) => {
      // Repeated headers (Received, Authentication-Results) come as arrays, topmost first. The topmost
      // Authentication-Results is the one our own mail system added; older ones can be forged by the sender.
      headersMap[key.toLowerCase()] = Array.isArray(value) ? getHeaderString(value[0]) : getHeaderString(value);
    });
    const receivedRaw = parsed.headers.get('received');
    const receivedHeaders = (Array.isArray(receivedRaw) ? receivedRaw : receivedRaw ? [receivedRaw] : []).map(getHeaderString);

    // 1. Check if this email has a nested attached email (e.g. Outlook Report Phishing button or Forward as Attachment)
    const attachedEmail = (parsed.attachments || []).find(att => {
      const ct = (att.contentType || '').toLowerCase();
      const fn = (att.filename || '').toLowerCase();
      return ct.includes('message/rfc822') || fn.endsWith('.eml') || (
        att.content && (
          att.content.slice(0, 100).toString().includes('From:') ||
          att.content.slice(0, 100).toString().includes('Received:')
        )
      );
    });

    if (attachedEmail?.content) {
      try {
        const innerParsed = await EmailParserService.parse(attachedEmail.content);
        innerParsed.isForwarded = true;
        innerParsed.forwardedBy = parsed.from?.text || getHeaderString(parsed.headers.get('from')) || 'Internal Reporter';
        return innerParsed;
      } catch (err) {
        console.warn('[EmailParser] Failed to unwrap nested email attachment, evaluating outer message:', err);
      }
    }

    const plainTextBody = parsed.text || '';
    const htmlBody = parsed.html || '';
    
    // 2. Check if this email was forwarded inline (e.g. user clicked "Forward" in Outlook/Gmail)
    let finalFrom = parsed.from?.text || '';
    let finalSubject = parsed.subject || '';
    let isForwarded = false;
    let forwardedBy: string | undefined;

    const forwardHeaderRegex = /(?:-----Original Message-----|---------- Forwarded message ---------|Begin forwarded message:)\s*[\r\n]+([\s\S]+?)(?:[\r\n]{2,}|$)/i;
    const forwardMatch = plainTextBody.match(forwardHeaderRegex);

    if (forwardMatch) {
      const headerBlock = forwardMatch[1];
      const fromMatch = headerBlock.match(/From:\s*([^\r\n]+)/i);
      const subjectMatch = headerBlock.match(/Subject:\s*([^\r\n]+)/i);

      if (fromMatch) {
        isForwarded = true;
        forwardedBy = parsed.from?.text || 'Internal Reporter';
        finalFrom = fromMatch[1].trim();
        if (subjectMatch) {
          finalSubject = subjectMatch[1].trim();
        }
      }
    }
    
    const attachments = (parsed.attachments || []).map(att => ({
      filename: att.filename || 'unknown',
      mimeType: att.contentType || 'application/octet-stream',
      size: att.size || 0,
      content: att.content
    }));

    // Links: real destinations (Safe Links etc. unwrapped), with the visible link text, plus links and
    // form targets inside HTML/SVG attachments, which open in a browser.
    const links: NonNullable<ParsedEmail['links']> = extractLinks(htmlBody, plainTextBody);
    for (const att of attachments) {
      if (HTML_LIKE.test(att.filename) || /text\/html|image\/svg/i.test(att.mimeType)) {
        const attHtml = att.content.toString('utf8');
        for (const l of extractLinks(attHtml, '')) {
          if (!links.some(x => x.url === l.url)) links.push({ ...l, inAttachment: att.filename });
        }
      }
    }
    const urls = links.map(l => l.url);
    const visibleText = [plainTextBody, htmlBody ? htmlToText(htmlBody) : ''].filter(Boolean).join('\n');

    const returnPathRaw = parsed.headers.get('return-path');
    const returnPath = returnPathRaw ? getHeaderString(returnPathRaw) : (headersMap['return-path'] || null);

    return {
      from: finalFrom,
      to: parsed.to ? (Array.isArray(parsed.to) ? parsed.to.map(t => t.text).join(', ') : parsed.to.text) : '',
      subject: finalSubject,
      date: parsed.date || null,
      messageId: parsed.messageId || '',
      replyTo: parsed.replyTo?.text || null,
      returnPath,
      headersMap,
      plainTextBody,
      htmlBody,
      urls,
      links,
      visibleText,
      receivedHeaders,
      attachments,
      isForwarded,
      forwardedBy
    };
  }
}
