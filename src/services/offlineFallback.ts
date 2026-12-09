import type {
  CommunityReport,
  ContentTypeInput,
  DashboardStats,
  RiskLevel,
  ScanResult,
  ThreatIndicator,
  UrlMetadata,
} from '../types/fraud';

const TRUSTED_BRAND_DOMAINS: Record<string, string[]> = {
  aws: ['amazon.com', 'aws.amazon.com', 'amazonaws.com'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'],
  google: ['google.com', 'accounts.google.com', 'gmail.com', 'googleapis.com'],
  microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'login.microsoftonline.com'],
  apple: ['apple.com', 'icloud.com'],
  paypal: ['paypal.com'],
  stripe: ['stripe.com'],
  github: ['github.com', 'githubusercontent.com'],
  hdfc: ['hdfcbank.com', 'hdfcbank.net'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com'],
  icici: ['icicibank.com'],
  axis: ['axisbank.com'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  npci: ['npci.org.in'],
  netflix: ['netflix.com'],
  dhl: ['dhl.com'],
  fedex: ['fedex.com'],
};

const HIGH_TRUST_SUFFIXES = [
  'amazon.com',
  'aws.amazon.com',
  'google.com',
  'microsoft.com',
  'microsoftonline.com',
  'apple.com',
  'github.com',
  'paypal.com',
  'stripe.com',
  'hdfcbank.com',
  'sbi.co.in',
  'onlinesbi.sbi',
  'icicibank.com',
  'axisbank.com',
  'gov.in',
  'gov.uk',
  'usa.gov',
  'edu',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'bit.do',
  'v.gd',
  's.id',
  'clck.ru',
  't.ly',
]);

const HIGH_RISK_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'club', 'work', 'click', 'loan', 'buzz', 'rest', 'icu', 'cam', 'zip', 'mov', 'ru', 'su',
]);

const SUSPICIOUS_URL_TOKENS = [
  'login', 'signin', 'verify', 'verification', 'kyc', 'suspend', 'suspended',
  'unlock', 'update', 'billing', 'wallet', 'claim', 'confirm', 'security-check',
  'auth', 'recover', 'otp', 'refund',
];

const BRAND_TYPOSQUATS: Array<[string, RegExp]> = [
  ['amazon', /amaz[o0]n|arnazon|amzon/],
  ['aws', /aws[-_](login|signin|verify|billing|console|support)|signin[-_]aws/],
  ['google', /g[o0]{2}gle|goog1e|g0ogle/],
  ['microsoft', /micr[o0]s[o0]ft|rnicrosoft|microsft/],
  ['paypal', /paypa[l1]|paypai/],
  ['hdfc', /hdfc[-_]|hdfcbnk/],
  ['sbi', /sbi[-_](kyc|online|login|verify)|onlinesbi[-_]/],
  ['icici', /icici[-_]/],
  ['paytm', /paytm[-_]|payt[rn]/],
  ['phonepe', /phonepe[-_]|ph0nepe/],
  ['apple', /app[l1]e[-_]id|ic[l1]oud[-_]/],
  ['netflix', /netf[l1]ix/],
  ['dhl', /dhl[-_](parcel|track|express|delivery)/],
];

const DOMAIN_ONLY_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?(?:\/[^\s]*)?$/i;
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const URL_EXTRACT_RE = /\b((?:https?:\/\/|ftp:\/\/)[^\s<>"')\]]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|in|co\.in|edu|gov|io|ly|tk|ml|ga|cf|gq|top|xyz|club|work|click|icu|ru|info|biz)(?:\/[^\s<>"')\]]*)?)/gi;

function isIpAddress(host: string): boolean {
  const cleaned = host.replace(/^\[|\]$/g, '');
  if (IPV4_RE.test(cleaned)) return true;
  return cleaned.includes(':') && /^[0-9a-f:]+$/i.test(cleaned);
}

function matchesSuffix(hostname: string, suffixes: string[]): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return suffixes.some((s) => host === s || host.endsWith(`.${s}`));
}

function resolveType(raw: string, requested: ContentTypeInput): 'url' | 'message' {
  if (requested === 'url' || requested === 'message') return requested;
  const trimmed = raw.trim();
  if (!trimmed.includes(' ') && !trimmed.includes('\n')) {
    const lower = trimmed.toLowerCase();
    if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('ftp://')) {
      return 'url';
    }
    if (DOMAIN_ONLY_RE.test(trimmed)) return 'url';
    const firstPart = trimmed.split('/')[0].split(':')[0];
    if (isIpAddress(firstPart)) return 'url';
  }
  return 'message';
}

function analyzeSingleUrl(rawUrl: string): { indicators: ThreatIndicator[]; meta: UrlMetadata } {
  const indicators: ThreatIndicator[] = [];
  const candidate = rawUrl.trim();
  const hasScheme = candidate.includes('://');
  const scheme = hasScheme ? candidate.split('://', 1)[0].toLowerCase() : 'none';

  let parsed: URL;
  try {
    parsed = new URL(hasScheme ? candidate : `http://${candidate}`);
  } catch {
    return {
      indicators: [
        {
          id: 'url_malformed',
          title: 'Malformed URL Syntax',
          severity: 'medium',
          weight: 30,
          evidence: candidate.slice(0, 80),
          explanation: 'The string could not be parsed cleanly as a standard web address.',
        },
      ],
      meta: {
        normalized_url: candidate,
        scheme,
        hostname: '',
        is_trusted_brand_domain: false,
        https_note: 'Invalid URL structure.',
      },
    };
  }

  const hasAtUserInfo = Boolean(parsed.username || parsed.password || parsed.href.split('/')[2]?.includes('@'));
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const isTrusted = matchesSuffix(hostname, HIGH_TRUST_SUFFIXES) && !hasAtUserInfo;

  if (hasAtUserInfo) {
    indicators.push({
      id: 'url_at_obfuscation',
      title: 'Embedded @ Authority Obfuscation',
      severity: 'high',
      weight: 45,
      evidence: candidate.slice(0, 80),
      explanation: "The URL contains an '@' symbol in the host section, masking the real destination domain.",
    });
  }

  if (isIpAddress(hostname)) {
    indicators.push({
      id: 'url_ip_host',
      title: 'Direct IP Address Host',
      severity: 'high',
      weight: 45,
      evidence: hostname,
      explanation: 'Legitimate customer portals and sign-in pages almost always use verified domain names rather than raw IP addresses.',
    });
  }

  if (hostname.includes('xn--')) {
    indicators.push({
      id: 'url_punycode_homograph',
      title: 'Punycode Lookalike Encoding (xn--)',
      severity: 'high',
      weight: 35,
      evidence: hostname,
      explanation: 'Internationalized domain encoding (xn--) can disguise non-Latin characters to mimic well-known brands.',
    });
  }

  const strippedWww = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(strippedWww)) {
    indicators.push({
      id: 'url_shortener',
      title: 'Masked Destination via URL Shortener',
      severity: 'medium',
      weight: 35,
      evidence: hostname,
      explanation: 'Shortened links hide the true destination domain until clicked.',
    });
  }

  let brandHit: string | null = null;
  for (const [brand, officialDomains] of Object.entries(TRUSTED_BRAND_DOMAINS)) {
    if (matchesSuffix(hostname, officialDomains)) continue;
    if (hostname.includes(brand)) {
      brandHit = brand;
      break;
    }
  }
  if (!brandHit) {
    for (const [brand, pattern] of BRAND_TYPOSQUATS) {
      const officialDomains = TRUSTED_BRAND_DOMAINS[brand] || [];
      if (officialDomains.length > 0 && matchesSuffix(hostname, officialDomains)) continue;
      if (pattern.test(hostname)) {
        brandHit = brand;
        break;
      }
    }
  }
  if (brandHit) {
    indicators.push({
      id: 'url_brand_impersonation',
      title: `Potential '${brandHit.toUpperCase()}' Brand Impersonation`,
      severity: 'high',
      weight: 42,
      evidence: hostname,
      explanation: `The domain references '${brandHit}' outside its verified official domain hierarchy.`,
    });
  }

  const labels = strippedWww.split('.').filter(Boolean);
  if (!isTrusted && labels.length >= 4 && !isIpAddress(hostname)) {
    indicators.push({
      id: 'url_excessive_subdomains',
      title: 'Excessive Subdomain Nesting',
      severity: 'medium',
      weight: 32,
      evidence: `${labels.length} domain labels (${hostname.slice(0, 70)})`,
      explanation: 'Deeply nested subdomains push the true root domain out of view on mobile screens.',
    });
  }

  const tld = labels[labels.length - 1] || '';
  if (HIGH_RISK_TLDS.has(tld) && !isIpAddress(hostname)) {
    indicators.push({
      id: 'url_high_risk_tld',
      title: `High-Abuse Top-Level Domain (.${tld})`,
      severity: 'medium',
      weight: 25,
      evidence: `.${tld} on ${hostname}`,
      explanation: `The '.${tld}' extension appears disproportionately in short-lived phishing campaigns.`,
    });
  }

  const matchedTokens = SUSPICIOUS_URL_TOKENS.filter(
    (tok) => pathAndQuery.includes(tok) || (!isTrusted && hostname.includes(tok))
  );

  if (scheme === 'http' && (matchedTokens.length > 0 || isIpAddress(hostname))) {
    indicators.push({
      id: 'url_unencrypted_http',
      title: 'Unencrypted HTTP on Sensitive Route',
      severity: 'medium',
      weight: 20,
      evidence: `http://${hostname}`,
      explanation: 'Sensitive account or verification paths served over plain HTTP lack transport encryption.',
    });
  }

  if (matchedTokens.length > 0 && !isTrusted) {
    indicators.push({
      id: 'url_credential_lure_tokens',
      title: 'Sensitive Action Keywords in Unverified URL',
      severity: matchedTokens.length >= 2 ? 'medium' : 'low',
      weight: matchedTokens.length >= 2 ? 25 : 16,
      evidence: matchedTokens.slice(0, 4).join(', '),
      explanation: 'The URL combines sensitive action keywords on an unverified domain.',
    });
  }

  const registeredLabel = labels.length >= 2 ? labels[labels.length - 2] : '';
  const hyphenCount = (registeredLabel.match(/-/g) || []).length;
  if ((hyphenCount >= 2 || candidate.length > 120) && !isTrusted) {
    indicators.push({
      id: 'url_hyphen_or_length',
      title: 'Convoluted URL Structure',
      severity: 'low',
      weight: 14,
      evidence: `length=${candidate.length}, hyphens=${hyphenCount}`,
      explanation: 'Multi-hyphenated domain names and long query strings are commonly generated in phishing kits.',
    });
  }

  return {
    indicators,
    meta: {
      normalized_url: candidate,
      scheme,
      hostname,
      is_trusted_brand_domain: isTrusted,
      https_note:
        scheme === 'https'
          ? 'HTTPS encrypts data in transit but does not prove a domain is trustworthy.'
          : 'No HTTPS encryption detected.',
    },
  };
}

function analyzeMessageText(text: string): { indicators: ThreatIndicator[]; extractedUrls: string[] } {
  const indicators: ThreatIndicator[] = [];
  const lower = text.toLowerCase();
  const extractedUrls: string[] = [];
  const seen = new Set<string>();

  for (const m of text.matchAll(URL_EXTRACT_RE)) {
    const u = m[0].replace(/[.,;:!?]+$/, '');
    if (!seen.has(u)) {
      seen.add(u);
      extractedUrls.push(u);
    }
  }

  const otpMatch =
    lower.match(/\b(share|send|tell|provide|forward|confirm|enter|reply\s+with|verify)\b.{0,45}\b(otp|one[- ]time\s+password|pin|cvv|mpin|password|passcode|6[- ]digit\s+code|seed\s+phrase)\b/) ||
    lower.match(/\b(otp|pin|cvv|mpin|passcode)\b.{0,40}\b(share|send|tell|agent|support|immediately|blocked|suspended)\b/);
  if (otpMatch) {
    indicators.push({
      id: 'msg_otp_credential_harvest',
      title: 'OTP, PIN, or Secret Credential Request',
      severity: 'high',
      weight: 48,
      evidence: otpMatch[0].slice(0, 90),
      explanation: 'Legitimate banks and support teams never ask you to share an OTP, PIN, CVV, or password.',
    });
  }

  const suspensionMatch =
    lower.match(/\b(account|netbanking|card|wallet|sim|upi|profile)\b.{0,45}\b(blocked|suspended|frozen|deactivated|closed|terminated|restricted|on\s+hold)\b/) ||
    lower.match(/\b(kyc|pan|aadhaar|re-?kyc)\b.{0,45}\b(incomplete|expired|pending|update\s+immediately|suspended|blocked)\b/);
  if (suspensionMatch) {
    indicators.push({
      id: 'msg_account_suspension_threat',
      title: 'Account Suspension or KYC Threat',
      severity: 'high',
      weight: 38,
      evidence: suspensionMatch[0].slice(0, 90),
      explanation: 'Threatening imminent account closure or KYC deactivation is a common pressure tactic.',
    });
  }

  const jobOrPrize = lower.match(/\b(internship|intern\s+role|selected\s+for|offer\s+letter|job\s+offer|remote\s+role|stipend|congratulations|lottery|prize|winner|grant)\b/);
  const advanceFee = lower.match(/\b(registration\s+fee|security\s+fee|security\s+deposit|refundable\s+fee|processing\s+fee|onboarding\s+fee|laptop\s+deposit|verification\s+charge|training\s+fee|pay\b.{0,25}\b(?:upi|rs\.?|inr|₹|\$))\b/);

  if (jobOrPrize && advanceFee) {
    indicators.push({
      id: 'msg_advance_fee_lure',
      title: 'Advance-Fee Internship, Job, or Prize Pattern',
      severity: 'high',
      weight: 50,
      evidence: `${jobOrPrize[0]} + ${advanceFee[0]}`.slice(0, 90),
      explanation: 'Reputable employers do not require refundable registration fees or deposits to confirm an offer.',
    });
  } else if (advanceFee) {
    indicators.push({
      id: 'msg_upfront_fee_request',
      title: 'Upfront Fee or Deposit Request',
      severity: 'medium',
      weight: 32,
      evidence: advanceFee[0].slice(0, 90),
      explanation: 'Requests for upfront registration or processing fees are strongly associated with advance-fee fraud.',
    });
  }

  const paymentMatch =
    lower.match(/\b(pay|send|transfer|deposit)\b.{0,40}\b(upi|gift\s*card|google\s*play|itunes|crypto|usdt|bitcoin|qr\s*code)\b/) ||
    lower.match(/\b(scan\s+qr\s+to\s+receive|accept\s+payment\s+by\s+entering\s+pin)\b/);
  if (paymentMatch) {
    indicators.push({
      id: 'msg_risky_payment_channel',
      title: 'Irreversible or High-Risk Payment Request',
      severity: 'medium',
      weight: 30,
      evidence: paymentMatch[0].slice(0, 90),
      explanation: 'Scammers favour instant UPI transfers, gift cards, or crypto because funds are hard to recover.',
    });
  }

  const urgencyMatch = lower.match(/\b(within\s+\d+\s*(?:hrs?|hours?|mins?|minutes?)|before\s+\d+\s*(?:am|pm)|urgent\s+action|act\s+now|immediately|last\s+warning|final\s+notice|avoid\s+suspension|expires?\s+today)\b/);
  if (urgencyMatch) {
    const hasOtherRisk = indicators.length > 0 || extractedUrls.length > 0;
    indicators.push({
      id: 'msg_urgency_pressure',
      title: 'Artificial Urgency or Time Pressure',
      severity: hasOtherRisk ? 'medium' : 'low',
      weight: hasOtherRisk ? 20 : 12,
      evidence: urgencyMatch[0].slice(0, 90),
      explanation: 'Time-boxed deadlines are engineered to rush decisions before you can verify independently.',
    });
  }

  const seenIds = new Set(indicators.map((i) => i.id));
  let highestUrlScore = 0;
  for (const urlStr of extractedUrls.slice(0, 5)) {
    const { indicators: uInds } = analyzeSingleUrl(urlStr);
    const uScore = uInds.reduce((sum, i) => sum + i.weight, 0);
    highestUrlScore = Math.max(highestUrlScore, uScore);
    for (const ind of uInds) {
      if (!seenIds.has(ind.id)) {
        seenIds.add(ind.id);
        indicators.push(ind);
      }
    }
  }

  if (extractedUrls.length > 0 && highestUrlScore >= 25 && indicators.some((i) => i.id.startsWith('msg_'))) {
    indicators.push({
      id: 'msg_lure_plus_risky_link',
      title: 'Social-Engineering Hook Paired with Risky Link',
      severity: 'high',
      weight: 18,
      evidence: extractedUrls[0].slice(0, 80),
      explanation: 'Combining urgent claims inside a message with a suspicious link is a primary phishing pattern.',
    });
  }

  return { indicators, extractedUrls };
}

export function runLocalDemoFallback(content: string, requestedType: ContentTypeInput = 'auto'): ScanResult {
  const cleaned = content.trim();
  if (!cleaned) {
    throw new Error('Please provide a URL or message to analyse.');
  }

  const resolvedType = resolveType(cleaned, requestedType);
  let indicators: ThreatIndicator[] = [];
  let extractedUrls: string[] = [];
  let urlMetadata: UrlMetadata | null = null;

  if (resolvedType === 'url') {
    const res = analyzeSingleUrl(cleaned);
    indicators = res.indicators;
    urlMetadata = res.meta;
    extractedUrls = [cleaned];
  } else {
    const res = analyzeMessageText(cleaned);
    indicators = res.indicators;
    extractedUrls = res.extractedUrls;
  }

  const riskScore = Math.min(100, Math.max(0, indicators.reduce((acc, item) => acc + item.weight, 0)));
  const riskLevel: RiskLevel = riskScore >= 60 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  indicators.sort((a, b) => b.weight - a.weight);

  const ids = new Set(indicators.map((i) => i.id));
  const recommendations: string[] = [];
  if (riskLevel === 'HIGH') {
    recommendations.push('Do not click any embedded links, reply to the sender, or share personal details.');
    if (ids.has('msg_otp_credential_harvest')) {
      recommendations.push('Never share OTPs, PINs, or CVV numbers; contact your bank immediately if any code was disclosed.');
    }
    if (ids.has('msg_advance_fee_lure') || ids.has('msg_risky_payment_channel')) {
      recommendations.push('Do not pay registration or security fees via UPI, gift cards, or crypto.');
    }
    recommendations.push('Verify through the official website or mobile app typed directly into your browser.');
  } else if (riskLevel === 'MEDIUM') {
    recommendations.push('Pause and verify the sender or destination independently through an official channel.');
    recommendations.push('Remember that HTTPS encryption alone does not certify that a domain is trustworthy.');
  } else {
    recommendations.push('No high-risk static anomalies were detected. Continue verifying unexpected requests independently.');
    recommendations.push('Local Demo mode checks lexical patterns only without external reputation lookups.');
  }

  const summary =
    riskLevel === 'HIGH'
      ? `LOCAL DEMO — High deception risk detected (${riskScore}/100) across ${indicators.length} indicator${indicators.length === 1 ? '' : 's'}.`
      : riskLevel === 'MEDIUM'
        ? `LOCAL DEMO — Moderate suspicion (${riskScore}/100) based on ${indicators.length} anomaly indicator${indicators.length === 1 ? '' : 's'}.`
        : `LOCAL DEMO — Low static risk (${riskScore}/100). No high-risk scam or spoofing patterns detected.`;

  return {
    scan_id: `FS-DEMO-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    content_type: resolvedType,
    input_preview: cleaned.length > 180 ? `${cleaned.slice(0, 180)}...` : cleaned,
    risk_score: riskScore,
    risk_level: riskLevel,
    summary,
    indicators,
    recommendations,
    extracted_urls: extractedUrls,
    url_metadata: urlMetadata,
    analysis_mode: 'local_demo_fallback',
    storage_backend: 'browser_local_demo',
    limitations_note:
      'LOCAL DEMO (In-Browser Rule Engine): Backend API was not used for this scan and AWS was not contacted. Static lexical analysis only.',
    is_demo: true,
  };
}

export function getLocalDemoDashboardSnapshot(): {
  stats: DashboardStats;
  history: ScanResult[];
  reports: CommunityReport[];
} {
  const sampleInputs: Array<{ content: string; type: ContentTypeInput }> = [
    {
      content:
        'Dear Customer, your HDFC Bank netbanking has been suspended due to incomplete KYC. Update PAN at http://hdfc-kyc-update.top/login within 24 hrs.',
      type: 'message',
    },
    {
      content: 'https://bit.ly/3xClaimPrizeNow',
      type: 'url',
    },
    {
      content: 'https://signin.aws.amazon.com/console',
      type: 'url',
    },
    {
      content:
        'Congratulations! Selected for remote Software Intern role. Pay refundable registration fee of Rs 1,999 via UPI before 6 PM.',
      type: 'message',
    },
  ];

  const history = sampleInputs.map((s, idx) => ({
    ...runLocalDemoFallback(s.content, s.type),
    scan_id: `FS-DEMO-104${idx + 1}`,
  }));

  const reports: CommunityReport[] = [
    {
      report_id: 'REP-DEMO-201',
      timestamp: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
      category: 'Fake KYC Suspension',
      content_type: 'url',
      target_preview: 'http://hdfc-kyc-update.top/login',
      description: 'SMS claiming netbanking suspension unless PAN and card PIN are updated within 24 hours.',
      risk_level: 'HIGH',
      risk_score: 92,
      reporter_region: 'Demo Sample · Mumbai',
      storage_backend: 'browser_local_demo',
      is_demo: true,
    },
    {
      report_id: 'REP-DEMO-202',
      timestamp: new Date(Date.now() - 1000 * 60 * 60).toISOString(),
      category: 'Internship Fee Scam',
      content_type: 'message',
      target_preview: 'Remote Software Intern offer asking Rs 1,999 refundable deposit via UPI',
      description: 'Spoofed recruiter demanding refundable laptop registration deposit.',
      risk_level: 'HIGH',
      risk_score: 88,
      reporter_region: 'Demo Sample · Bengaluru',
      storage_backend: 'browser_local_demo',
      is_demo: true,
    },
  ];

  const avg = Math.round(history.reduce((acc, s) => acc + s.risk_score, 0) / history.length);

  return {
    stats: {
      total_scans: history.length,
      live_scan_count: 0,
      demo_scan_count: history.length,
      total_reports: reports.length,
      live_report_count: 0,
      high_risk_count: history.filter((s) => s.risk_level === 'HIGH').length,
      medium_risk_count: history.filter((s) => s.risk_level === 'MEDIUM').length,
      low_risk_count: history.filter((s) => s.risk_level === 'LOW').length,
      average_risk_score: avg,
      channel_split: {
        url: history.filter((s) => s.content_type === 'url').length,
        message: history.filter((s) => s.content_type === 'message').length,
      },
      storage_backend: 'browser_local_demo',
      has_demo_records: true,
    },
    history,
    reports,
  };
}
