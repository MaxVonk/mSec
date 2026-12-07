import fs from 'fs/promises';
import path from 'path';
import { MailboxPollerConfig, PhishPilotReport } from '../../types/phishpilot.js';
import { SyncTrigger } from '../../types/security.js';
import { GraphConnector } from '../graphConnector.js';
import { store } from '../store.js';
import { ReportGeneratorService } from './reportGenerator.js';
import { CoachingService, REPLY_SUBJECT_PREFIX } from './coachingService.js';
import { EmailParserService } from './emailParser.js';
import { orgDomain, emailDomain } from './domainUtils.js';
import { SyncLogService } from '../syncLogService.js';

/** A PhishPilot reply: our subject prefix, or sent from the report mailbox itself. */
export function isOwnReply(subject: string | undefined, from: string | undefined, mailbox: string): boolean {
  const subj = (subject ?? '').replace(/^\s*((re|fw|fwd|vb|sv|vs)\s*:\s*)*/i, '');
  return subj.startsWith(REPLY_SUBJECT_PREFIX) || (!!from && from.toLowerCase() === mailbox.toLowerCase());
}

/**
 * True when the address belongs to our organisation: the report mailbox's domain, plus any domains in
 * PHISHPILOT_REPLY_DOMAINS (comma-separated).
 */
export function isInternalAddress(address: string, mailbox: string): boolean {
  const domain = emailDomain(address);
  if (!domain) return false;
  const allowed = [emailDomain(mailbox), ...(process.env.PHISHPILOT_REPLY_DOMAINS ?? '').split(',')]
    .map(d => d?.trim().toLowerCase())
    .filter((d): d is string => !!d)
    .map(orgDomain);
  return allowed.includes(orgDomain(domain));
}

const CONFIG_FILE = path.resolve('.msec_data/phishpilot_mailbox_config.json');

export class MailboxPollerService {
  private static pollTimer: NodeJS.Timeout | null = null;
  private static config: MailboxPollerConfig = {
    mailbox: process.env.PHISHPILOT_MAILBOX || 'phish@company.com',
    enabled: false,
    pollingIntervalMinutes: 5,
    lastStatus: 'IDLE',
    totalImportedCount: 0
  };

  public static async init(): Promise<void> {
    try {
      await fs.mkdir(path.dirname(CONFIG_FILE), { recursive: true });
      const raw = await fs.readFile(CONFIG_FILE, 'utf-8');
      this.config = { ...this.config, ...JSON.parse(raw) };
    } catch {
      // Default config
    }

    if (this.config.enabled) {
      this.startBackgroundPoller();
    }
  }

  public static getConfig(): MailboxPollerConfig {
    return this.config;
  }

  public static async updateConfig(newConfig: Partial<MailboxPollerConfig>): Promise<MailboxPollerConfig> {
    this.config = { ...this.config, ...newConfig };
    await fs.mkdir(path.dirname(CONFIG_FILE), { recursive: true });
    await fs.writeFile(CONFIG_FILE, JSON.stringify(this.config, null, 2));

    if (this.config.enabled) {
      this.startBackgroundPoller();
    } else {
      this.stopBackgroundPoller();
    }

    return this.config;
  }

  public static startBackgroundPoller(): void {
    this.stopBackgroundPoller();
    const intervalMs = Math.max(1, this.config.pollingIntervalMinutes) * 60 * 1000;
    this.pollTimer = setInterval(() => {
      this.syncMailbox('SCHEDULED').catch(err => console.error('[MailboxPoller] Background sync error:', err));
    }, intervalMs);
    this.pollTimer.unref();
    console.log(`[MailboxPoller] Started background polling for ${this.config.mailbox} every ${this.config.pollingIntervalMinutes}m`);
  }

  public static stopBackgroundPoller(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  /** The raw MIME of a message (keeps attached .eml reports intact), or a fallback from the Graph metadata. */
  private static async fetchMessageContent(msg: any, mailbox: string, headers: Record<string, string>): Promise<string | Buffer> {
    try {
      const mimeRes = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(mailbox)}/messages/${msg.id}/$value`, { headers });
      if (mimeRes.ok) return Buffer.from(await mimeRes.arrayBuffer());
    } catch (mimeErr) {
      console.warn('[MailboxPoller] Could not fetch raw MIME, falling back to message metadata:', mimeErr);
    }
    const emlAttachment = msg.attachments?.find((att: any) =>
      (att['@odata.type']?.includes('fileAttachment') || att['@odata.type']?.includes('itemAttachment')) &&
      (att.name?.toLowerCase().endsWith('.eml') || att.contentType === 'message/rfc822')
    );
    if (emlAttachment?.contentBytes) return Buffer.from(emlAttachment.contentBytes, 'base64');
    return msg.body?.content || '';
  }

  /**
   * Syncs unread messages from target mailbox in Microsoft 365
   */
  public static async syncMailbox(trigger: SyncTrigger = 'MANUAL'): Promise<{ processedCount: number; reports: PhishPilotReport[]; error?: string }> {
    const startTime = Date.now();
    const graphConfig = store.getConfig().graph;
    if (!graphConfig.tenantId || !graphConfig.clientId || !graphConfig.clientSecret) {
      const err = 'Microsoft Graph credentials not configured in Connectors settings.';
      this.config.lastStatus = 'ERROR';
      this.config.lastError = err;
      SyncLogService.addLog({
        timestamp: new Date().toISOString(),
        source: 'PHISHPILOT_MAILBOX',
        sourceLabel: `PhishPilot Mailbox (${this.config.mailbox})`,
        trigger,
        status: 'ERROR',
        importedCount: 0,
        durationMs: Date.now() - startTime,
        message: 'Mailbox sync failed: Microsoft Graph credentials not configured.',
        errors: [err]
      });
      return { processedCount: 0, reports: [], error: err };
    }

    const mailbox = this.config.mailbox;
    if (!mailbox) {
      const err = 'No target mailbox address specified.';
      this.config.lastStatus = 'ERROR';
      this.config.lastError = err;
      SyncLogService.addLog({
        timestamp: new Date().toISOString(),
        source: 'PHISHPILOT_MAILBOX',
        sourceLabel: 'PhishPilot Mailbox',
        trigger,
        status: 'ERROR',
        importedCount: 0,
        durationMs: Date.now() - startTime,
        message: 'Mailbox sync failed: No target mailbox address specified.',
        errors: [err]
      });
      return { processedCount: 0, reports: [], error: err };
    }

    try {
      const token = await GraphConnector.getAccessToken(graphConfig);
      const headers = {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      // 1. Fetch unread messages from Inbox
      const url = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(mailbox)}/mailFolders/inbox/messages?$top=50&$filter=isRead eq false&$expand=attachments`;
      const res = await fetch(url, { headers });

      if (!res.ok) {
        const errText = await res.text();
        throw new Error(`Graph API mailbox read error (${res.status}): ${errText}`);
      }

      const data = await res.json() as any;
      const messages = Array.isArray(data.value) ? data.value : [];
      const generatedReports: PhishPilotReport[] = [];

      const errors: string[] = [];
      let skipped = 0;
      const markRead = (id: string) =>
        fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(mailbox)}/messages/${id}`, {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ isRead: true })
        }).catch(() => {});

      // Each message on its own: one that fails is logged and marked read, so it can't block the others
      // or be retried forever.
      for (const msg of messages) {
        const reporterEmail: string | undefined = msg.from?.emailAddress?.address;
        try {
          // PhishPilot's own replies (sent from this mailbox, or bounced back) are not reports.
          if (isOwnReply(msg.subject, reporterEmail, mailbox)) {
            skipped++;
            await markRead(msg.id);
            continue;
          }

          const emlContentToAnalyze = await this.fetchMessageContent(msg, mailbox, headers);
          if (!emlContentToAnalyze) {
            skipped++;
            await markRead(msg.id);
            continue;
          }

          // Someone reported one of PhishPilot's replies (forwarded or attached): don't analyse it or answer it.
          const inner = await EmailParserService.parse(emlContentToAnalyze);
          if (isOwnReply(inner.subject, undefined, mailbox)) {
            skipped++;
            await markRead(msg.id);
            continue;
          }

          const report = await ReportGeneratorService.generateReport(emlContentToAnalyze);
          generatedReports.push(report);

          // Replies go only to people in our own organisation: anyone can send mail to the report mailbox.
          if (this.config.enableAutoReply !== false && reporterEmail && isInternalAddress(reporterEmail, mailbox)) {
            CoachingService.sendCoachingFeedback(report, reporterEmail, mailbox).catch(err => {
              console.error('[MailboxPoller] Error sending coaching reply:', err);
            });
          }
          await markRead(msg.id);
        } catch (err: any) {
          const reason = `"${msg.subject ?? '(no subject)'}": ${err?.message ?? err}`;
          console.error('[MailboxPoller] Failed to process message', reason);
          errors.push(reason);
          await markRead(msg.id);
        }
      }

      const durationMs = Date.now() - startTime;
      this.config.lastPollTimestamp = new Date().toISOString();
      this.config.lastStatus = 'SUCCESS';
      this.config.lastError = undefined;
      this.config.totalImportedCount += generatedReports.length;
      await this.updateConfig(this.config);

      SyncLogService.addLog({
        timestamp: new Date().toISOString(),
        source: 'PHISHPILOT_MAILBOX',
        sourceLabel: `PhishPilot Mailbox (${this.config.mailbox})`,
        trigger,
        status: 'SUCCESS',
        importedCount: generatedReports.length,
        durationMs,
        message: generatedReports.length > 0
          ? `Processed ${generatedReports.length} reported email(s) from ${this.config.mailbox}.`
          : `Mailbox check completed. No new unread messages in ${this.config.mailbox}.`,
        details: `Target: ${this.config.mailbox} | Fetched: ${messages.length} message(s) | Skipped: ${skipped} | Failed: ${errors.length}`,
        ...(errors.length ? { errors } : {})
      });

      return { processedCount: generatedReports.length, reports: generatedReports };
    } catch (e: any) {
      const durationMs = Date.now() - startTime;
      this.config.lastStatus = 'ERROR';
      this.config.lastError = e.message;
      SyncLogService.addLog({
        timestamp: new Date().toISOString(),
        source: 'PHISHPILOT_MAILBOX',
        sourceLabel: `PhishPilot Mailbox (${this.config.mailbox})`,
        trigger,
        status: 'ERROR',
        importedCount: 0,
        durationMs,
        message: `Mailbox sync error: ${e.message}`,
        errors: [e.message]
      });
      return { processedCount: 0, reports: [], error: e.message };
    }
  }
}
