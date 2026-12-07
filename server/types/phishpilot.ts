export type PhishPilotVerdict = 'LEGITIMATE' | 'SUSPICIOUS' | 'PHISHING';

export interface ParsedEmail {
  from: string;
  to: string;
  subject: string;
  date: Date | null;
  messageId: string;
  replyTo: string | null;
  returnPath: string | null;
  headersMap: Record<string, string>;
  plainTextBody: string;
  htmlBody: string;
  /** Real link destinations (rewritten links such as Safe Links are unwrapped). */
  urls: string[];
  /** Links with their visible text; inAttachment is set for links found inside an HTML/SVG attachment. */
  links?: { url: string; wrappedUrl?: string; text?: string; inAttachment?: string }[];
  /** Subject-free visible text: plain body plus HTML body with tags removed. */
  visibleText?: string;
  /** All Received headers, topmost first. */
  receivedHeaders?: string[];
  attachments: {
    filename: string;
    mimeType: string;
    size: number;
    content: Buffer;
  }[];
  isForwarded?: boolean;
  forwardedBy?: string;
}

export interface ParsedEmailSummary {
  from: string;
  to: string;
  subject: string;
  date: string;
  replyTo: string;
  returnPath: string;
  bodyPreview: string;
  urlCount: number;
  attachmentCount: number;
  isForwarded?: boolean;
  forwardedBy?: string;
}

export interface HeaderCheck {
  name: string;
  result: 'pass' | 'fail' | 'softfail' | 'none' | 'unknown';
  detail?: string;
  dnsRecord?: string;
}

export interface DnsAuthDetails {
  spfRecord?: string;
  spfEvaluated?: string;
  dkimSelector?: string;
  dkimDomain?: string;
  dkimKeyFound?: boolean;
  dmarcRecord?: string;
  dmarcPolicy?: string;
  dmarcAlignment?: 'aligned' | 'unaligned' | 'none';
}

export interface HeaderAnalysisResult {
  spf: HeaderCheck;
  dkim: HeaderCheck;
  dmarc: HeaderCheck;
  replyToMismatch: boolean;
  returnPathMismatch: boolean;
  receivedHops: number;
  originIps: string[];
  checks: HeaderCheck[];
  dnsAuth?: DnsAuthDetails;
  /** Microsoft 365 composite authentication (compauth), the verdict Exchange Online itself reached. */
  compauth?: { result: 'pass' | 'fail' | 'softfail' | 'none' | 'unknown'; reason?: string };
  /** Days since the sender's domain was registered (RDAP); null when unknown. */
  senderDomainAgeDays?: number | null;
  /** Reply-To is a lookalike of the sender's domain (eligoclub.com -> eliqoclub.com). */
  replyToLookalike?: boolean;
  /** What the receiving system did on a DMARC failure (none, quarantine, reject, oreject, ...). */
  dmarcAction?: string;
}

export interface ReputationSource {
  source: string;
  result: string;
  detail?: string;
  maliciousCount?: number;
  totalEngines?: number;
}

export interface HomoglyphResult {
  isSuspicious: boolean;
  impersonatedBrand?: string;
  matchedTarget?: string;
  punycode?: string;
  similarityScore?: number;
  explanation?: string;
}

export interface UrlAnalysisResult {
  url: string;
  domain: string;
  domainAgeDays: number | null;
  isMalicious: boolean;
  isDeceptive: boolean;
  reputationSources: ReputationSource[];
  homoglyph?: HomoglyphResult;
  /** The link as written in the mail, when it was rewritten (e.g. by Safe Links). */
  wrappedUrl?: string;
  /** The link's visible text. */
  linkText?: string;
  /** A brand name used in a domain the brand doesn't own. */
  brandImpersonation?: string;
  /** Where domainAgeDays came from: an RDAP registration date, or unknown. */
  domainAgeSource?: 'rdap' | 'unknown';
  /** Set when the link was found inside an HTML/SVG attachment. */
  inAttachment?: string;
  /** Free web hosting the link points to (edgeone.app, pages.dev, ...). */
  freeHosting?: string;
  /** Top-level domain with a high share of abuse (.cfd, .top, ...). */
  abusedTld?: string;
  /** Machine-generated looking domain name (g3v7x4r8n2km). */
  looksRandom?: boolean;
}

export interface QrCodeAnalysisResult {
  source: 'ATTACHMENT' | 'BODY_IMAGE';
  filename?: string;
  decodedUrl: string;
  domain?: string;
  isMalicious: boolean;
  reputationSources: ReputationSource[];
  homoglyph?: HomoglyphResult;
  riskPoints: number;
}

export interface AttachmentAnalysisResult {
  filename: string;
  mimeType: string;
  size: number;
  sha256: string;
  md5: string;
  isSuspiciousExtension: boolean;
  isPasswordProtected: boolean;
  isMalicious: boolean;
  reputationSources: ReputationSource[];
  /** HTML/SVG attachment that asks for a password or posts a form. */
  hasCredentialForm?: boolean;
  /** HTML, SVG and similar files that open in a browser. */
  isHtmlLike?: boolean;
}

export interface AiClassification {
  classification: PhishPilotVerdict;
  confidence: number;
  keyFindings: string[];
  indicators: string[];
  recommendedActions: string[];
  modelUsed: string;
}

export interface MicrosoftSecurityEnrichment {
  senderEntraStatus?: {
    isInternalUser: boolean;
    userPrincipalName?: string;
    displayName?: string;
    accountEnabled?: boolean;
    isVipOrExecutive?: boolean;
    impersonationDetected?: boolean;
    riskLevel?: 'none' | 'low' | 'medium' | 'high' | 'hidden' | 'unknown';
    riskDetail?: string;
  };
  defenderTiResults?: {
    checkedDomain?: string;
    reputationScore?: number;
    verdict?: 'clean' | 'suspicious' | 'malicious' | 'unknown';
    tags?: string[];
  };
  eopDeliveryStatus?: {
    spamConfidenceLevel?: number;
    bulkConfidenceLevel?: number;
    antispamDirection?: 'Inbound' | 'Outbound' | 'IntraOrg';
    verdictDescription?: string;
  };
}

export interface RiskScoreItem {
  condition: string;
  points: number;
  triggered: boolean;
  detail?: string;
  /** A finding that makes the mail phishing on its own, whatever the total score. */
  critical?: boolean;
}

export interface RiskScoreBreakdown {
  totalScore: number;
  maxPossible: number;
  items: RiskScoreItem[];
  deterministicVerdict: PhishPilotVerdict;
}

export interface RemediationLog {
  action: 'PURGE_TENANT' | 'BLOCK_SENDER' | 'REVOKE_SESSION';
  timestamp: string;
  status: 'SUCCESS' | 'SIMULATED' | 'FAILED';
  target: string;
  details: string;
  operator: string;
}

export interface ThreatCorrelation {
  incidentId: string;
  incidentTitle: string;
  severity: string;
  provider: string;
  matchedEntity: string;
  matchType: 'IP' | 'DOMAIN' | 'HASH' | 'USER';
}

export interface PhishPilotReport {
  id: string;
  timestamp: string;
  verdict: PhishPilotVerdict;
  riskScore: number;
  confidence: number;
  emailSummary: ParsedEmailSummary;
  headerAnalysis: HeaderAnalysisResult;
  urlAnalysis: UrlAnalysisResult[];
  attachmentAnalysis: AttachmentAnalysisResult[];
  qrCodeAnalysis?: QrCodeAnalysisResult[];
  aiClassification: AiClassification | null;
  riskBreakdown: RiskScoreBreakdown;
  recommendedActions: string[];
  microsoftEnrichment?: MicrosoftSecurityEnrichment;
  remediationLogs?: RemediationLog[];
  correlations?: ThreatCorrelation[];
  escalatedIncidentId?: string;
}

export interface PhishPilotStats {
  totalAnalyzed: number;
  verdictCounts: Record<PhishPilotVerdict, number>;
  topMaliciousDomains: string[];
  recentReports: PhishPilotReport[];
}

export interface MailboxPollerConfig {
  mailbox: string;
  enabled: boolean;
  enableAutoReply?: boolean;
  pollingIntervalMinutes: number;
  lastPollTimestamp?: string;
  lastStatus?: 'SUCCESS' | 'ERROR' | 'IDLE';
  lastError?: string;
  totalImportedCount: number;
}

export type UserRole = 'ADMIN' | 'ANALYST' | 'READONLY';

export interface UserSessionProfile {
  id: string;
  username?: string;
  displayName: string;
  email: string;
  role: UserRole;
  jobTitle?: string;
  avatarUrl?: string;
  isAuthenticated: boolean;
  tenantId?: string;
  mustChangePassword?: boolean;
}

export interface UserRecord {
  id: string;
  username: string;
  displayName: string;
  email: string;
  role: UserRole;
  passwordHash: string;
  salt: string;
  isActive: boolean;
  mustChangePassword?: boolean;
  createdAt: string;
  lastLogin?: string;
}

export interface PublicUser {
  id: string;
  username: string;
  displayName: string;
  email: string;
  role: UserRole;
  isActive: boolean;
  mustChangePassword?: boolean;
  createdAt: string;
  lastLogin?: string;
}
