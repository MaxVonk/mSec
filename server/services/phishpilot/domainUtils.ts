/**
 * Domain helpers shared by the PhishPilot analyzers: registrable ("organisational") domains,
 * brands and the domains they really send from, and unwrapping of rewritten links
 * (Microsoft Safe Links etc.), so that analysis looks at the real destination.
 */

/** Public suffixes with two labels that are common in mail we see. Not a full PSL, but enough to group sender domains. */
const TWO_LABEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.kr', 'co.in', 'co.za',
  'com.br', 'com.cn', 'com.mx', 'com.tr', 'com.sg', 'com.hk', 'com.ar', 'com.pl', 'com.ua', 'com.ru',
]);

/** "mail.eu.contoso.co.uk" -> "contoso.co.uk". Lower-cased, trailing dot removed. */
export function orgDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, '');
  const labels = h.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  return TWO_LABEL_SUFFIXES.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

/** True when two hosts belong to the same organisational domain (bounce.contoso.com ~ contoso.com). */
export function sameOrg(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  return orgDomain(a) === orgDomain(b);
}

/** Extracts the domain of the first e-mail address in a header value such as `"Name" <a@b.com>`. */
export function emailDomain(value: string | null | undefined): string | null {
  if (!value) return null;
  const angle = value.match(/<[^>@\s]+@([^>\s]+)>/);
  const m = angle ?? value.match(/[^\s<>"@]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return m ? m[1].toLowerCase().replace(/[>.]+$/, '') : null;
}

/** The display-name part of `"Microsoft 365" <x@y>`, without quotes. */
export function displayName(value: string | null | undefined): string {
  if (!value) return '';
  const lt = value.indexOf('<');
  return (lt > 0 ? value.slice(0, lt) : '').replace(/["']/g, '').trim();
}

export interface Brand {
  name: string;
  /** Words that, in a display name, subject or domain, claim to be this brand. */
  tokens: string[];
  /** Organisational domains the brand really uses. */
  domains: string[];
}

/** Brands that phishing commonly claims to be, including Swedish banks and authorities. */
export const BRANDS: Brand[] = [
  {
    name: 'Microsoft',
    tokens: ['microsoft', 'office365', 'office 365', 'microsoft 365', 'm365', 'o365', 'outlook', 'onedrive', 'sharepoint', 'azure'],
    domains: ['microsoft.com', 'office.com', 'office365.com', 'outlook.com', 'live.com', 'microsoftonline.com', 'sharepoint.com', 'onmicrosoft.com', 'azure.com', 'microsoft365.com', 'msn.com', 'skype.com', 'teams.microsoft.com', 'mail.microsoft', 'cloud.microsoft', 'aka.ms', 'microsoftstore.com', 'bing.com', 'linkedin.com'],
  },
  { name: 'DocuSign', tokens: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
  { name: 'GitHub', tokens: ['github'], domains: ['github.com', 'githubusercontent.com', 'github.io', 'githubassets.com'] },
  { name: 'Adobe', tokens: ['adobe', 'acrobat'], domains: ['adobe.com', 'adobesign.com', 'echosign.com'] },
  { name: 'Google', tokens: ['google', 'gmail'], domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'ggpht.com', 'google.se', 'goo.gl', 'forms.gle'] },
  { name: 'Apple', tokens: ['apple', 'icloud'], domains: ['apple.com', 'icloud.com', 'me.com'] },
  { name: 'PayPal', tokens: ['paypal'], domains: ['paypal.com', 'paypal.se'] },
  { name: 'Dropbox', tokens: ['dropbox'], domains: ['dropbox.com', 'dropboxmail.com'] },
  { name: 'DHL', tokens: ['dhl'], domains: ['dhl.com', 'dhl.se', 'dhl.de'] },
  { name: 'PostNord', tokens: ['postnord'], domains: ['postnord.com', 'postnord.se'] },
  { name: 'BankID', tokens: ['bankid'], domains: ['bankid.com'] },
  { name: 'Swedbank', tokens: ['swedbank'], domains: ['swedbank.se', 'swedbank.com'] },
  { name: 'SEB', tokens: ['seb bank', 'sebgroup'], domains: ['seb.se', 'sebgroup.com'] },
  { name: 'Handelsbanken', tokens: ['handelsbanken'], domains: ['handelsbanken.se', 'handelsbanken.com'] },
  { name: 'Nordea', tokens: ['nordea'], domains: ['nordea.se', 'nordea.com'] },
  { name: 'Skatteverket', tokens: ['skatteverket'], domains: ['skatteverket.se'] },
  { name: 'Klarna', tokens: ['klarna'], domains: ['klarna.com', 'klarna.se'] },
  { name: 'Netflix', tokens: ['netflix'], domains: ['netflix.com'] },
];

/** Brand whose name appears in `text` (word match, case-insensitive). */
export function brandClaimedIn(text: string): Brand | null {
  const t = ` ${text.toLowerCase().replace(/[^a-z0-9åäö]+/g, ' ')} `;
  for (const b of BRANDS) {
    for (const tok of b.tokens) {
      if (t.includes(` ${tok} `)) return b;
    }
  }
  return null;
}

/** True when the host belongs to one of the brand's own domains. */
export function isBrandDomain(brand: Brand, host: string): boolean {
  const org = orgDomain(host);
  const h = host.toLowerCase();
  return brand.domains.some((d) => org === d || h === d || h.endsWith(`.${d}`));
}

/** True when the host belongs to any known brand's own domains. */
export function isAnyBrandDomain(host: string): boolean {
  return BRANDS.some((b) => isBrandDomain(b, host));
}

/**
 * A brand name used inside a domain that the brand doesn't own, e.g. login.m365-kontoverifiering.com
 * or microsoft-support.help. Checks every label and hyphen-separated part, not only the first label.
 */
export function brandInForeignDomain(host: string): Brand | null {
  const h = host.toLowerCase();
  if (isAnyBrandDomain(h)) return null;
  const parts = h.split(/[.-]/).filter(Boolean);
  for (const b of BRANDS) {
    for (const tok of b.tokens) {
      if (tok.includes(' ')) continue;
      if (tok.length < 4 && !['m365', 'o365', 'dhl', 'seb'].includes(tok)) continue;
      // Exact part ("m365-login") or a part that starts/ends with the brand ("microsoftsupport").
      if (parts.some((p) => p === tok || (tok.length >= 6 && (p.startsWith(tok) || p.endsWith(tok))))) return b;
    }
  }
  return null;
}

// ---------- links ----------

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const code = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/**
 * Unwraps link-rewriting services so the real destination is analysed:
 * Microsoft Safe Links, Proofpoint URL Defense (v2/v3), Mimecast-style ?url=, Google redirects.
 * Applied repeatedly, since links can be wrapped more than once.
 */
export function unwrapUrl(raw: string): string {
  let url = raw.trim();
  for (let i = 0; i < 4; i++) {
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      return url;
    }
    const host = u.hostname.toLowerCase();
    let next: string | null = null;
    if (host.endsWith('safelinks.protection.outlook.com') || host.endsWith('safelinks.protection.office365.us')) {
      next = u.searchParams.get('url');
    } else if (host === 'urldefense.proofpoint.com' && u.searchParams.get('u')) {
      next = u.searchParams.get('u')!.replace(/-/g, '%').replace(/_/g, '/');
      try {
        next = decodeURIComponent(next);
      } catch {
        /* keep as is */
      }
    } else if (host === 'urldefense.com' && u.pathname.startsWith('/v3/__')) {
      next = u.pathname.slice('/v3/__'.length).split('__;')[0];
    } else if ((host === 'www.google.com' || host === 'google.com') && u.pathname === '/url') {
      next = u.searchParams.get('q') ?? u.searchParams.get('url');
    } else if (host.includes('mimecast') && u.searchParams.get('url')) {
      next = u.searchParams.get('url');
    }
    if (!next || next === url) return url;
    url = next;
  }
  return url;
}

export interface ExtractedLink {
  /** The real destination, after unwrapping. */
  url: string;
  /** The link as written in the mail, if it was rewritten. */
  wrappedUrl?: string;
  /** Visible link text (HTML anchors only). */
  text?: string;
}

/** Links from HTML anchors (href + text) and bare URLs in text/HTML, unwrapped and de-duplicated. */
export function extractLinks(html: string, text: string): ExtractedLink[] {
  const out = new Map<string, ExtractedLink>();
  const add = (raw: string, linkText?: string) => {
    const decoded = decodeEntities(raw).trim().replace(/[)\].,;:!?]+$/, '');
    if (!/^https?:\/\//i.test(decoded)) return;
    const url = unwrapUrl(decoded);
    const existing = out.get(url);
    if (existing) {
      if (!existing.text && linkText) existing.text = linkText;
      return;
    }
    out.set(url, { url, wrappedUrl: url !== decoded ? decoded : undefined, text: linkText || undefined });
  };

  for (const m of html.matchAll(/<a\b[^>]*?\bhref\s*=\s*(["'])(.*?)\1[^>]*>([\s\S]*?)<\/a>/gi)) {
    const linkText = decodeEntities(m[3].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    add(m[2], linkText);
  }
  // Form targets, e.g. a credential form posting to the attacker.
  for (const m of html.matchAll(/<form\b[^>]*?\baction\s*=\s*(["'])(.*?)\1/gi)) add(m[2]);
  for (const m of `${text}\n${htmlToText(html)}`.matchAll(/https?:\/\/[^\s<>"']+/gi)) add(m[0]);
  return [...out.values()];
}

/** Visible text of an HTML body (tags, scripts and styles removed). */
export function htmlToText(html: string): string {
  return decodeEntities(
    html
      .replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, ' ')
      .replace(/<br\s*\/?>|<\/p>|<\/div>/gi, '\n')
      .replace(/<[^>]+>/g, ' '),
  )
    .replace(/[ \t]+/g, ' ')
    .trim();
}

/** HTML that asks for a password or posts a form somewhere: a credential-harvesting page. */
export function hasCredentialForm(html: string): boolean {
  return /<input\b[^>]*type\s*=\s*["']?password/i.test(html) || (/<form\b/i.test(html) && /<input\b/i.test(html) && /(password|lösenord|passwd|login|logga in)/i.test(html));
}

/**
 * Free web hosting, site builders and tunnels: anyone can publish a page there in minutes, so they are
 * a favourite place for phishing pages. Legitimate business mail rarely links to them.
 */
const FREE_HOSTING = [
  'edgeone.app', 'pages.dev', 'workers.dev', 'r2.dev', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com', 'glitch.me',
  'onrender.com', 'herokuapp.com', 'repl.co', 'replit.app', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'loca.lt',
  'weebly.com', 'wixsite.com', 'godaddysites.com', 'square.site', 'webflow.io', 'framer.app', 'carrd.co', 'blogspot.com',
  'firebasestorage.googleapis.com', 'storage.googleapis.com', 'blob.core.windows.net', 'web.core.windows.net', 'azurewebsites.net',
  'ipfs.io', 'dweb.link', 'fleek.co', 'surge.sh', 'github.io', 'gitbook.io', 'notion.site', 'typedream.app', 'mystrikingly.com',
  'jimdosite.com', 'yolasite.com', 'sites.google.com', 'forms.gle', 'jotform.com', 'formstack.com', 'hubspotpagebuilder.com',
];

/** The free-hosting service a host is on, if any. */
export function freeHostingOf(host: string): string | null {
  const h = host.toLowerCase();
  return FREE_HOSTING.find((d) => h === d || h.endsWith(`.${d}`)) ?? null;
}

/** Edit distance (insertions, deletions, substitutions). */
export function editDistance(a: string, b: string): number {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

/**
 * Two different domains that look almost the same (eligoclub.com vs eliqoclub.com): the trick behind
 * invoice fraud, where replies go to the attacker's lookalike.
 */
export function isLookalikeOf(a: string, b: string): boolean {
  const x = orgDomain(a);
  const y = orgDomain(b);
  if (x === y) return false;
  const nameX = x.split('.')[0];
  const nameY = y.split('.')[0];
  if (nameX.length < 4 || nameY.length < 4) return false;
  if (nameX === nameY) return true; // same name, other TLD: contoso.com vs contoso.co
  const d = editDistance(nameX, nameY);
  return d > 0 && d <= (Math.max(nameX.length, nameY.length) >= 8 ? 2 : 1);
}

/**
 * Domains of the same organisation under different names: luma-mail.com, luma.link and luma.com, or
 * contoso.com and contoso-mail.se. Compared on the name before the TLD and its hyphen parts.
 */
export function relatedOrg(a: string, b: string): boolean {
  const x = orgDomain(a).split('.')[0];
  const y = orgDomain(b).split('.')[0];
  if (x === y) return true;
  const px = x.split('-').filter((p) => p.length >= 4);
  const py = y.split('-').filter((p) => p.length >= 4);
  return px.includes(y) || py.includes(x) || px.some((p) => py.includes(p));
}

/** Top-level domains with a high share of abuse (cheap, little vetting). */
const ABUSED_TLDS = ['xyz', 'top', 'cfd', 'sbs', 'icu', 'cyou', 'rest', 'click', 'buzz', 'lol', 'mom', 'quest', 'bond', 'beauty', 'hair', 'skin',
  'makeup', 'autos', 'boats', 'yachts', 'motorcycles', 'tk', 'ml', 'ga', 'cf', 'gq', 'su', 'zip', 'mov', 'country', 'stream', 'gdn', 'loan', 'work'];

export function abusedTld(host: string): string | null {
  const tld = host.toLowerCase().split('.').pop() ?? '';
  return ABUSED_TLDS.includes(tld) ? tld : null;
}

/**
 * A machine-generated looking name such as g3v7x4r8n2km: letters and several digits mixed, or a long
 * run without vowels. Checked on the name before the TLD.
 */
export function looksRandom(host: string): boolean {
  const name = orgDomain(host).split('.')[0].replace(/-/g, '');
  if (name.length < 8) return false;
  const digits = (name.match(/\d/g) ?? []).length;
  const letters = (name.match(/[a-z]/g) ?? []).length;
  const vowels = (name.match(/[aeiouy]/g) ?? []).length;
  const alternations = (name.match(/[a-z]\d|\d[a-z]/g) ?? []).length;
  if (digits >= 3 && letters >= 3 && alternations >= 4) return true;
  return letters >= 10 && vowels / letters < 0.2;
}

/** Consumer mail services: a company writing from one of these is unusual. */
const FREE_MAIL = ['gmail.com', 'googlemail.com', 'hotmail.com', 'hotmail.se', 'outlook.com', 'outlook.se', 'live.com', 'live.se', 'msn.com',
  'yahoo.com', 'yahoo.se', 'ymail.com', 'icloud.com', 'me.com', 'aol.com', 'gmx.com', 'gmx.de', 'web.de', 'mail.ru', 'yandex.ru', 'yandex.com',
  'proton.me', 'protonmail.com', 'aruba.it', 'libero.it', 'zoho.com', 'mail.com', 'telia.com', 'spray.se', 'bredband.net'];

export function isFreeMail(host: string): boolean {
  return FREE_MAIL.includes(orgDomain(host)) || FREE_MAIL.includes(host.toLowerCase());
}

/** Words that make a display name read as a company or a function rather than a person. */
const ORG_WORDS = /\b(hotel|hotell|bank|support|service|services|team|booking|bookings|reservation|reservations|helpdesk|it-?support|security|payroll|hr|invoice|invoices|billing|delivery|post|kundtjänst|kundservice|ekonomi|administration|admin|customer|account|accounts|travel|resor)\b/i;

/**
 * The display name presents a company ("Embassy Hotel") whose name appears nowhere in the sending domain
 * (aruba.it, biorpin.com). Returns the display name when it is such a mismatch.
 */
export function orgNameMismatch(displayName: string, senderHost: string): boolean {
  if (!ORG_WORDS.test(displayName)) return false;
  const host = senderHost.toLowerCase().replace(/[^a-z0-9.]/g, '');
  const words = displayName.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 4 && !ORG_WORDS.test(w));
  if (words.length === 0) return false;
  return !words.some((w) => host.includes(w));
}

/**
 * Domains that Microsoft Defender for Office 365 Attack Simulation Training uses for simulated phishing links,
 * as published at https://learn.microsoft.com/en-us/defender-office-365/attack-simulation-training-get-started
 * (list read 2026-12-07). Check that page now and then: Microsoft adds domains.
 */
const ATTACK_SIMULATION_DOMAINS = new Set(`
attemplate.com bankmenia.com bankmenia.de bankmenia.es bankmenia.fr bankmenia.it bankmenia.org banknown.de
banknown.es banknown.fr banknown.it banknown.org browsersch.com browsersch.de browsersch.es browsersch.fr
browsersch.it browsersch.org docdeliveryapp.com docdeliveryapp.net docstoreinternal.com docstoreinternal.net
doctorican.de doctorican.es doctorican.fr doctorican.org doctrical.com doctrical.de doctrical.es doctrical.fr
doctrical.it doctrical.org doctricant.com doctrings.com doctrings.de doctrings.es doctrings.fr doctrings.it
doctrings.org exportants.com exportants.de exportants.es exportants.fr exportants.it exportants.org
financerta.com financerta.de financerta.es financerta.fr financerta.it financerta.org financerts.com
financerts.de financerts.es financerts.fr financerts.it financerts.org hardwarecheck.net hrsupportint.com
mcsharepoint.com mesharepoint.com officence.com officenced.com officences.com officentry.com officested.com
passwordle.de passwordle.fr passwordle.it passwordle.org payrolltooling.com payrolltooling.net prizeably.com
prizeably.de prizeably.es prizeably.fr prizeably.it prizeably.org prizegiveaway.net prizegives.com
prizemons.com prizesforall.com prizewel.com prizewings.com resetts.de resetts.es resetts.fr resetts.it
resetts.org salarytoolint.com salarytoolint.net securembly.com securembly.de securembly.es securembly.fr
securembly.it securembly.org securetta.de securetta.es securetta.fr securetta.it shareholds.com
sharepointen.com sharepointin.com sharepointle.com sharesbyte.com sharession.com sharestion.com supportin.de
supportin.es supportin.fr supportin.it supportres.de supportres.es supportres.fr supportres.it supportres.org
techidal.com techidal.de techidal.fr techidal.it techniel.de techniel.es techniel.fr techniel.it
templateau.com templatent.com templatern.com windocyte.com
`.split(/\s+/).filter(Boolean));

/** True for a link host on Microsoft's Attack Simulation Training list (a phishing simulation). */
export function isAttackSimulationDomain(host: string): boolean {
  return ATTACK_SIMULATION_DOMAINS.has(orgDomain(host));
}
