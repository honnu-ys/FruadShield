import { useState } from 'react';
import { ShieldAlert, ShieldCheck, Info } from 'lucide-react';
import type { ThreatIndicator } from '../types/fraud';

interface UrlAnatomyXRayProps {
  url: string;
  indicators: ThreatIndicator[];
}

interface UrlToken {
  id: string;
  role: 'Protocol' | 'Subdomain' | 'Root Domain' | 'TLD' | 'Path / Query';
  value: string;
  status: 'safe' | 'caution' | 'danger';
  tacticNote: string;
}

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'club', 'work', 'click', 'loan', 'buzz', 'rest', 'icu', 'cam', 'zip', 'mov', 'ru', 'su',
]);

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'is.gd', 'cutt.ly', 'ow.ly', 'shorturl.at', 'rebrand.ly', 'tiny.cc',
]);

const REDIRECT_PARAM_RE = /[?&](redirect|next|url|return|target|continue|goto)=/i;
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function parseUrlTokens(rawUrl: string, indicators: ThreatIndicator[]): UrlToken[] {
  const candidate = rawUrl.trim();
  const hasScheme = candidate.includes('://');
  let parsed: URL;
  try {
    parsed = new URL(hasScheme ? candidate : `http://${candidate}`);
  } catch {
    return [
      {
        id: 'malformed',
        role: 'Root Domain',
        value: candidate,
        status: 'danger',
        tacticNote: 'Malformed URL syntax that cannot be cleanly resolved into standard domain segments.',
      },
    ];
  }

  const indicatorIds = new Set(indicators.map((i) => i.id));
  const tokens: UrlToken[] = [];

  const schemeLabel = hasScheme ? `${parsed.protocol}//` : 'http:// (inferred)';
  const isHttpSensitive = indicatorIds.has('url_unencrypted_http');
  tokens.push({
    id: 'protocol',
    role: 'Protocol',
    value: schemeLabel,
    status: parsed.protocol === 'http:' ? (isHttpSensitive ? 'danger' : 'caution') : 'safe',
    tacticNote:
      parsed.protocol === 'https:'
        ? 'HTTPS encrypts traffic in transit, though phishing domains also use free TLS certificates.'
        : 'Plain HTTP transmits data unencrypted and is unusual for legitimate login or banking portals.',
  });

  const host = parsed.hostname.toLowerCase();
  const isIp = IPV4_RE.test(host);

  if (isIp) {
    tokens.push({
      id: 'root-ip',
      role: 'Root Domain',
      value: host,
      status: 'danger',
      tacticNote: 'Raw IP-address host detected. Authentic customer sign-in pages use registered brand domains instead of bare IPs.',
    });
  } else {
    const parts = host.split('.').filter(Boolean);
    const tld = parts.length >= 2 ? parts[parts.length - 1] : '';
    const rootDomain = parts.length >= 2 ? parts[parts.length - 2] : host;
    const subdomains = parts.length > 2 ? parts.slice(0, parts.length - 2).join('.') : '';

    if (subdomains) {
      const excessive = indicatorIds.has('url_excessive_subdomains');
      const hasBrandInSub = ['login', 'verify', 'secure', 'account', 'aws', 'hdfc', 'paypal'].some((k) =>
        subdomains.includes(k)
      );
      tokens.push({
        id: 'subdomain',
        role: 'Subdomain',
        value: `${subdomains}.`,
        status: excessive ? 'danger' : hasBrandInSub && indicatorIds.has('url_brand_impersonation') ? 'caution' : 'safe',
        tacticNote: excessive
          ? `Excessive subdomain nesting (${parts.length} labels) pushes the real controlling domain out of mobile screen view.`
          : 'Subdomains sit to the left of the root domain and are controlled by whoever owns the root domain.',
      });
    }

    const isShortener = SHORTENERS.has(host) || SHORTENERS.has(host.replace(/^www\./, ''));
    const isBrandSpoof = indicatorIds.has('url_brand_impersonation');
    tokens.push({
      id: 'root',
      role: 'Root Domain',
      value: rootDomain,
      status: isBrandSpoof ? 'danger' : isShortener ? 'caution' : 'safe',
      tacticNote: isBrandSpoof
        ? 'Brand lookalike or typosquatting detected on an unofficial root domain.'
        : isShortener
          ? 'URL shortener service masks the final destination domain until opened.'
          : 'Primary registered domain name that controls this web address.',
    });

    if (tld) {
      const riskyTld = SUSPICIOUS_TLDS.has(tld);
      tokens.push({
        id: 'tld',
        role: 'TLD',
        value: `.${tld}`,
        status: riskyTld ? 'danger' : 'safe',
        tacticNote: riskyTld
          ? `Top-level domain '.${tld}' is disproportionately abused in disposable phishing campaigns.`
          : `Standard '.${tld}' top-level domain extension.`,
      });
    }
  }

  const pathQuery = `${parsed.pathname === '/' && !parsed.search ? '' : parsed.pathname}${parsed.search}`;
  if (pathQuery) {
    const hasRedirect = REDIRECT_PARAM_RE.test(pathQuery);
    const hasLureToken = indicatorIds.has('url_credential_lure_tokens');
    tokens.push({
      id: 'path',
      role: 'Path / Query',
      value: pathQuery,
      status: hasRedirect || hasLureToken ? 'caution' : 'safe',
      tacticNote: hasRedirect
        ? 'Contains a redirect parameter (e.g. redirect=/next=) that can bounce users to an external destination.'
        : hasLureToken
          ? 'Path contains sensitive action keywords (login, verify, kyc, claim) on this domain.'
          : 'Destination route and query parameters inspected statically.',
    });
  }

  return tokens;
}

export function UrlAnatomyXRay({ url, indicators }: UrlAnatomyXRayProps) {
  const tokens = parseUrlTokens(url, indicators);
  const [activeTokenId, setActiveTokenId] = useState<string>(
    () => tokens.find((t) => t.status === 'danger')?.id || tokens.find((t) => t.status === 'caution')?.id || tokens[0]?.id || ''
  );

  const activeToken = tokens.find((t) => t.id === activeTokenId) || tokens[0];

  const toneClasses = {
    danger: 'border-[#FF704D]/60 bg-[#FF704D]/12 text-[#FF704D]',
    caution: 'border-[#F5B749]/60 bg-[#F5B749]/12 text-[#F5B749]',
    safe: 'border-[#83D6C5]/40 bg-[#83D6C5]/10 text-[#83D6C5]',
  };

  return (
    <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
            URL Anatomy &amp; Deception X-Ray
          </h3>
          <p className="mt-0.5 text-xs text-[#9299A5]">
            Select any color-coded segment to inspect where manipulation occurs without opening the link.
          </p>
        </div>

        <div className="flex items-center gap-4 font-mono text-[11px] text-[#9299A5]">
          <span className="text-[#FF704D]">High Risk Token</span>
          <span className="text-[#F5B749]">Caution</span>
          <span className="text-[#83D6C5]">Nominal</span>
        </div>
      </div>

      {/* Interactive Token Strip */}
      <div className="mt-5 flex flex-wrap items-stretch gap-2 rounded-lg border border-[#252B35] bg-[#101319] p-4">
        {tokens.map((token) => {
          const isSelected = activeToken?.id === token.id;
          return (
            <button
              key={token.id}
              type="button"
              onClick={() => setActiveTokenId(token.id)}
              className={`group flex flex-col items-start rounded-md border px-3 py-2 text-left transition-all cursor-pointer ${
                toneClasses[token.status]
              } ${isSelected ? 'ring-1 ring-[#E9E4D9]' : 'opacity-85 hover:opacity-100'}`}
            >
              <span className="font-mono text-[10px] uppercase tracking-wider opacity-80">
                {token.role}
              </span>
              <span className="mt-0.5 break-all font-mono text-xs font-semibold text-[#E9E4D9]">
                {token.value}
              </span>
            </button>
          );
        })}
      </div>

      {/* Selected Token Explanation */}
      {activeToken && (
        <div className="mt-4 flex items-start gap-3 rounded-lg border border-[#252B35] bg-[#101319] p-4">
          {activeToken.status === 'danger' ? (
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#FF704D]" />
          ) : activeToken.status === 'caution' ? (
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#F5B749]" />
          ) : (
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#83D6C5]" />
          )}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <span className="font-semibold text-[#E9E4D9]">{activeToken.role}</span>
              <span aria-hidden="true" className="text-[#9299A5]">·</span>
              <span className="break-all text-[#83D6C5]">{activeToken.value}</span>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#9299A5]">{activeToken.tacticNote}</p>
          </div>
        </div>
      )}
    </div>
  );
}
