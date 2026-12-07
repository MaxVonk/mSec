import { PhishPilotReport } from '../../types/phishpilot.js';
import { GraphConnector } from '../graphConnector.js';
import { store } from '../store.js';

/** Every reply's subject starts with this; the mailbox poller uses it to skip PhishPilot's own replies. */
export const REPLY_SUBJECT_PREFIX = '[PhishPilot Analysis]';

/** Escapes text for HTML. Subjects and finding details come from the reported mail, i.e. from the attacker. */
export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** True when the report found a Microsoft Attack Simulation Training link (a training exercise). */
export function isSimulation(report: PhishPilotReport): boolean {
  return report.riskBreakdown.items.some(i => i.triggered && i.condition === 'Phishing Simulation Link');
}

type Kind = 'SIMULATION' | 'PHISHING' | 'SUSPICIOUS' | 'LEGITIMATE';

export class CoachingService {
  /**
   * The reply to the person who reported a mail. It says what the automated checks found and what to do,
   * and never promises more than that: nothing here is a human review, and no mail is removed automatically.
   *
   * @param reporterName name or address used for the greeting
   * @param securityContact where people should turn for help; shown in every reply
   */
  public static generateCoachingHtml(
    report: PhishPilotReport,
    reporterName?: string,
    securityContact: string = CoachingService.securityContact()
  ): { subject: string; html: string } {
    const kind: Kind = isSimulation(report) ? 'SIMULATION' : report.verdict;
    const contact = escapeHtml(securityContact);
    const reportedSubject = report.emailSummary.subject || 'Reported email';

    const copy: Record<Kind, { subjectTag: string; color: string; badge: string; summary: string; steps: string[]; tip: string }> = {
      SIMULATION: {
        subjectTag: 'Phishing Simulation - Well Spotted: ',
        color: '#10b981',
        badge: '🎯 PHISHING SIMULATION • WELL SPOTTED',
        summary: '<strong>This was a phishing simulation from our security awareness training.</strong> Reporting it was exactly the right thing to do.',
        steps: [
          '<strong>Nothing more to do.</strong> You can delete the email.',
          'Keep reporting emails like this one: real attacks look just the same.',
        ],
        tip: '<strong>👏 Well done!</strong> Spotting and reporting suspicious emails is the best protection we have.',
      },
      PHISHING: {
        subjectTag: 'Phishing Detected: ',
        color: '#ef4444',
        badge: '🚨 PHISHING DETECTED',
        summary: '<strong>Our automated checks found strong signs that this email is a phishing attack.</strong> It is likely designed to steal login details or money, or to install malware.',
        steps: [
          '<strong>Do not click links, open attachments, or reply.</strong> Delete the email.',
          `<strong>If you already clicked a link or entered your password:</strong> change your password right away and contact ${contact}.`,
        ],
        tip: '<strong>💡 Security tip:</strong> Attackers fake urgency and well-known names. Check unexpected payment or login requests through another channel, such as a phone call or Teams.',
      },
      SUSPICIOUS: {
        subjectTag: 'Caution Recommended: ',
        color: '#f59e0b',
        badge: '⚠️ CAUTION RECOMMENDED',
        summary: '<strong>This email has some warning signs.</strong> The automated checks could not confirm that it is an attack, but could not confirm that it is safe either.',
        steps: [
          '<strong>Do not click links or open attachments</strong> until you have confirmed with the sender through another channel, such as a phone call or Teams.',
          `If you are unsure, or have already clicked something, contact ${contact}.`,
        ],
        tip: '<strong>💡 Security tip:</strong> Look at the actual sender address, not just the name shown. Attackers often use a familiar name with an unrelated address.',
      },
      LEGITIMATE: {
        subjectTag: 'No Threat Found: ',
        color: '#64748b',
        badge: 'NO THREAT FOUND BY AUTOMATED CHECKS',
        summary: '<strong>Our automated checks found no clear signs of phishing in this email.</strong> Automated checks can miss things, so this is not a guarantee that the email is safe.',
        steps: [
          'If you expected this email and know the sender, you can treat it as normal.',
          `<strong>If something still feels wrong</strong>, such as an unexpected request for a login, a payment or bank-detail change, don't act on it. Contact ${contact}.`,
        ],
        tip: '<strong>👏 Thank you for reporting.</strong> When in doubt, reporting is always the right call.',
      },
    };
    const c = copy[kind];

    const subject = `${REPLY_SUBJECT_PREFIX} ${c.subjectTag}${reportedSubject}`;

    let greetingName = 'there';
    if (reporterName) {
      const first = reporterName.includes('@') ? reporterName.split('@')[0].split('.')[0] : reporterName.split(' ')[0];
      if (first) greetingName = first.charAt(0).toUpperCase() + first.slice(1);
    }

    const triggeredReasons = report.riskBreakdown.items
      .filter(i => i.triggered)
      .map(i => `<li style="margin-bottom: 6px;"><strong>${escapeHtml(i.condition)}</strong>: <span style="color: #64748b;">${escapeHtml(i.detail)}</span></li>`)
      .join('');
    const stepsHtml = c.steps.map(s => `<li style="margin-bottom: 6px;">${s}</li>`).join('');
    const verdictLine = kind === 'SIMULATION'
      ? 'Verdict: PHISHING SIMULATION'
      : `Verdict: ${report.verdict} (risk score ${report.riskScore}/100)`;

    const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f1f5f9; margin: 0; padding: 24px; color: #1e293b;">
  <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px; overflow: hidden;">
    <div style="background: #0f172a; padding: 28px 24px; text-align: center; color: #ffffff;">
      <div style="font-size: 20px; font-weight: 800; color: #38bdf8; margin-bottom: 4px;">PhishPilot SecOps</div>
      <div style="font-size: 13px; color: #94a3b8;">Automated analysis of the email you reported</div>
      <div><span style="display: inline-block; padding: 8px 18px; border-radius: 9999px; font-weight: 800; font-size: 13px; color: #ffffff; background-color: ${c.color}; margin-top: 14px;">${c.badge}</span></div>
      <div style="font-size: 12px; color: #94a3b8; margin-top: 8px; font-family: monospace;">${verdictLine}</div>
    </div>
    <div style="padding: 28px 24px; line-height: 1.6; font-size: 14px;">
      <p style="font-size: 15px; margin-top: 0;">Hello ${escapeHtml(greetingName)},</p>
      <p>Thank you for reporting the email <em>"${escapeHtml(reportedSubject)}"</em>.</p>
      <div style="background: #f8fafc; border-left: 4px solid ${c.color}; padding: 14px 18px; margin: 18px 0; border-radius: 0 10px 10px 0;">
        <div style="font-weight: 700; color: #0f172a; margin-bottom: 4px;">Summary</div>
        <div style="color: #334155;">${c.summary}</div>
      </div>
      ${triggeredReasons ? `<p style="margin-top: 20px;"><strong>What the checks found:</strong></p>
      <ul style="padding-left: 20px; color: #334155;">${triggeredReasons}</ul>` : ''}
      <p style="margin-top: 20px; font-weight: 700; color: #0f172a;">What you should do:</p>
      <ul style="padding-left: 20px; color: #334155;">${stepsHtml}</ul>
      <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 18px; margin-top: 24px; font-size: 13px; color: #475569;">${c.tip}</div>
    </div>
    <div style="background: #f8fafc; border-top: 1px solid #e2e8f0; padding: 16px 24px; font-size: 12px; color: #64748b; text-align: center;">
      Generated automatically by <strong>PhishPilot</strong>. Questions: ${contact}
    </div>
  </div>
</body>
</html>`;

    return { subject, html };
  }

  /** Who people should contact: PHISHPILOT_SECURITY_CONTACT, or else the PhishPilot report mailbox. */
  public static securityContact(mailbox?: string): string {
    return process.env.PHISHPILOT_SECURITY_CONTACT || mailbox || process.env.PHISHPILOT_MAILBOX || 'your IT department';
  }

  /**
   * Sends the reply from the PhishPilot mailbox (`fromMailbox`) to the reporter through Microsoft Graph.
   * Without Graph credentials it only logs what it would send.
   */
  public static async sendCoachingFeedback(report: PhishPilotReport, recipientEmail: string, fromMailbox: string): Promise<boolean> {
    const { subject, html } = this.generateCoachingHtml(report, recipientEmail, this.securityContact(fromMailbox));
    const graphConfig = store.getConfig().graph;
    if (!(graphConfig.tenantId && graphConfig.clientId && graphConfig.clientSecret)) {
      console.log(`[CoachingService] (Simulation) Reply for ${recipientEmail}: "${subject}"`);
      return true;
    }
    try {
      const token = await GraphConnector.getAccessToken(graphConfig);
      const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(fromMailbox)}/sendMail`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: {
            subject,
            body: { contentType: 'HTML', content: html },
            toRecipients: [{ emailAddress: { address: recipientEmail } }],
          },
          saveToSentItems: true,
        }),
      });
      if (!res.ok) console.error(`[CoachingService] sendMail failed (${res.status}): ${await res.text()}`);
      return res.ok;
    } catch (err) {
      console.error('[CoachingService] Error sending reply:', err);
      return false;
    }
  }
}
