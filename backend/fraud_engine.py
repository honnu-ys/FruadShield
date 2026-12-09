"""FraudShield Heuristic Threat Detection Engine.

Pure-Python static lexical and pattern analysis engine shared by:
- Local FastAPI development server (`backend/local_server.py`)
- AWS Lambda handler (`backend/lambda_handler.py`)
- Unified Express bridge (`server.ts`)

Security guarantee:
URLs are NEVER opened, fetched, or resolved over the network. All analysis is
performed statically on the supplied string without external HTTP requests.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import urlparse

RiskLevel = Literal["LOW", "MEDIUM", "HIGH"]
ContentType = Literal["auto", "url", "message"]
SeverityLevel = Literal["low", "medium", "high"]

# Verified official root domains for high-targeted brands.
# Subdomains of these exact roots (e.g. signin.aws.amazon.com) are recognized
# as matching official domain hierarchy rather than lookalike spoofing.
TRUSTED_BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "aws": ("amazon.com", "aws.amazon.com", "amazonaws.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "aws.amazon.com"),
    "google": ("google.com", "accounts.google.com", "gmail.com", "googleapis.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "login.microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "paypal": ("paypal.com",),
    "stripe": ("stripe.com",),
    "github": ("github.com", "githubusercontent.com"),
    "hdfc": ("hdfcbank.com", "hdfcbank.net"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "npci": ("npci.org.in",),
    "netflix": ("netflix.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
}

HIGH_TRUST_SUFFIXES: Tuple[str, ...] = (
    "amazon.com",
    "aws.amazon.com",
    "google.com",
    "microsoft.com",
    "microsoftonline.com",
    "apple.com",
    "github.com",
    "paypal.com",
    "stripe.com",
    "hdfcbank.com",
    "sbi.co.in",
    "onlinesbi.sbi",
    "icicibank.com",
    "axisbank.com",
    "gov.in",
    "gov.uk",
    "usa.gov",
    "edu",
)

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "bit.do",
    "v.gd",
    "s.id",
    "clck.ru",
    "t.ly",
}

HIGH_RISK_TLDS: set[str] = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "xyz",
    "club",
    "work",
    "click",
    "loan",
    "buzz",
    "rest",
    "icu",
    "cam",
    "zip",
    "mov",
    "ru",
    "su",
}

SUSPICIOUS_URL_TOKENS: set[str] = {
    "login",
    "signin",
    "verify",
    "verification",
    "kyc",
    "suspend",
    "suspended",
    "unlock",
    "update",
    "billing",
    "wallet",
    "claim",
    "confirm",
    "security-check",
    "auth",
    "recover",
    "otp",
    "refund",
}

BRAND_TYPOSQUAT_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("amazon", r"amaz[o0]n|arnazon|amzon"),
    ("aws", r"aws[-_](login|signin|verify|billing|console|support)|signin[-_]aws"),
    ("google", r"g[o0]{2}gle|goog1e|g0ogle"),
    ("microsoft", r"micr[o0]s[o0]ft|rnicrosoft|microsft"),
    ("paypal", r"paypa[l1]|paypai"),
    ("hdfc", r"hdfc[-_]|hdfcbnk"),
    ("sbi", r"sbi[-_](kyc|online|login|verify)|onlinesbi[-_]"),
    ("icici", r"icici[-_]"),
    ("paytm", r"paytm[-_]|payt[rn]"),
    ("phonepe", r"phonepe[-_]|ph0nepe"),
    ("apple", r"app[l1]e[-_]id|ic[l1]oud[-_]"),
    ("netflix", r"netf[l1]ix"),
    ("dhl", r"dhl[-_](parcel|track|express|delivery)"),
)

URL_EXTRACT_RE = re.compile(
    r"(?i)\b((?:https?://|ftp://)[^\s<>\"'\)\]]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|in|co\.in|edu|gov|io|ly|tk|ml|ga|cf|gq|top|xyz|club|work|click|icu|ru|info|biz)(?:/[^\s<>\"'\)\]]*)?)"
)

DOMAIN_ONLY_RE = re.compile(
    r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?(?:/[^\s]*)?$"
)


@dataclass
class Indicator:
    id: str
    title: str
    severity: SeverityLevel
    weight: int
    evidence: str
    explanation: str


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _domain_matches_suffix(hostname: str, suffixes: Tuple[str, ...]) -> bool:
    host = hostname.lower().rstrip(".")
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


def _detect_content_type(raw_content: str, requested_type: ContentType) -> Literal["url", "message"]:
    if requested_type in ("url", "message"):
        return requested_type
    stripped = raw_content.strip()
    if " " not in stripped and "\n" not in stripped:
        if stripped.lower().startswith(("http://", "https://", "ftp://")):
            return "url"
        if DOMAIN_ONLY_RE.match(stripped):
            return "url"
        # IPv4 URL without scheme e.g. 192.168.1.1/login
        first_part = stripped.split("/")[0].split(":")[0]
        if _is_ip_address(first_part):
            return "url"
    return "message"


def _analyze_single_url(raw_url: str) -> Tuple[List[Indicator], Dict[str, Any]]:
    indicators: List[Indicator] = []
    candidate = raw_url.strip()
    has_scheme = "://" in candidate
    parsed = urlparse(candidate if has_scheme else f"http://{candidate}")
    scheme = candidate.split("://", 1)[0].lower() if has_scheme else "none"

    netloc = parsed.netloc.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    is_trusted_domain = _domain_matches_suffix(hostname, HIGH_TRUST_SUFFIXES) and "@" not in netloc

    # 1. Credential / '@' masking in authority
    if "@" in netloc:
        indicators.append(
            Indicator(
                id="url_at_obfuscation",
                title="Embedded @ Authority Obfuscation",
                severity="high",
                weight=45,
                evidence=netloc[:80],
                explanation="The URL contains an '@' symbol in the host section, which browsers interpret as userinfo before the real destination domain.",
            )
        )

    # 2. Raw IP literal host
    if _is_ip_address(hostname):
        indicators.append(
            Indicator(
                id="url_ip_host",
                title="Direct IP Address Host",
                severity="high",
                weight=45,
                evidence=hostname,
                explanation="Legitimate customer portals and sign-in pages almost always use verified domain names rather than raw IP addresses.",
            )
        )

    # 3. Punycode / IDN homograph check
    if "xn--" in hostname:
        indicators.append(
            Indicator(
                id="url_punycode_homograph",
                title="Punycode Lookalike Encoding (xn--)",
                severity="high",
                weight=35,
                evidence=hostname,
                explanation="Internationalized domain encoding (xn--) can disguise non-Latin characters to mimic well-known brand names.",
            )
        )

    # 4. URL shortener
    if hostname in URL_SHORTENERS or (hostname.startswith("www.") and hostname[4:] in URL_SHORTENERS):
        indicators.append(
            Indicator(
                id="url_shortener",
                title="Masked Destination via URL Shortener",
                severity="medium",
                weight=35,
                evidence=hostname,
                explanation="Shortened links hide the true destination domain until clicked, making it harder to verify where credentials or payments are going.",
            )
        )

    # 5. Brand impersonation / typosquatting (skip if genuinely on official brand root)
    brand_hit: Optional[str] = None
    for brand, official_domains in TRUSTED_BRAND_DOMAINS.items():
        if _domain_matches_suffix(hostname, official_domains):
            continue
        if brand in hostname:
            brand_hit = brand
            break
    if not brand_hit:
        for brand, pattern in BRAND_TYPOSQUAT_PATTERNS:
            official_domains = TRUSTED_BRAND_DOMAINS.get(brand, ())
            if official_domains and _domain_matches_suffix(hostname, official_domains):
                continue
            if re.search(pattern, hostname):
                brand_hit = brand
                break

    if brand_hit:
        indicators.append(
            Indicator(
                id="url_brand_impersonation",
                title=f"Potential '{brand_hit.upper()}' Brand Impersonation",
                severity="high",
                weight=42,
                evidence=hostname,
                explanation=f"The domain references '{brand_hit}' outside its verified official domain hierarchy, a common hallmark of lookalike phishing infrastructure.",
            )
        )

    # 6. Excessive subdomains (ignore standard 'www.' and verified brand hierarchies)
    effective_host = hostname[4:] if hostname.startswith("www.") else hostname
    labels = [lbl for lbl in effective_host.split(".") if lbl]
    if not is_trusted_domain and len(labels) >= 4 and not _is_ip_address(hostname):
        indicators.append(
            Indicator(
                id="url_excessive_subdomains",
                title="Excessive Subdomain Nesting",
                severity="medium",
                weight=32,
                evidence=f"{len(labels)} domain labels ({hostname[:70]})",
                explanation="Deeply nested subdomains (for example, login.verify.account.domain.tld) are frequently used to push the true root domain out of view on mobile screens.",
            )
        )

    # 7. High-risk / disposable TLD
    tld = labels[-1] if labels else ""
    if tld in HIGH_RISK_TLDS and not _is_ip_address(hostname):
        indicators.append(
            Indicator(
                id="url_high_risk_tld",
                title=f"High-Abuse Top-Level Domain (.{tld})",
                severity="medium",
                weight=25,
                evidence=f".{tld} on {hostname}",
                explanation=f"The '.{tld}' extension appears disproportionately in short-lived phishing and fake-support campaigns due to low registration friction.",
            )
        )

    # 8. Unencrypted HTTP with sensitive path or raw IP
    matched_tokens = [tok for tok in SUSPICIOUS_URL_TOKENS if tok in path_and_query or (not is_trusted_domain and tok in hostname)]
    if scheme == "http" and (matched_tokens or _is_ip_address(hostname)):
        indicators.append(
            Indicator(
                id="url_unencrypted_http",
                title="Unencrypted HTTP on Sensitive Route",
                severity="medium",
                weight=20,
                evidence=f"http://{hostname}",
                explanation="Sensitive account or verification paths served over plain HTTP lack transport encryption and are unusual for legitimate financial or cloud services.",
            )
        )

    # 9. Credential lure tokens on unverified domains
    if matched_tokens and not is_trusted_domain:
        weight = 25 if len(matched_tokens) >= 2 else 16
        severity: SeverityLevel = "medium" if len(matched_tokens) >= 2 else "low"
        indicators.append(
            Indicator(
                id="url_credential_lure_tokens",
                title="Sensitive Action Keywords in Unverified URL",
                severity=severity,
                weight=weight,
                evidence=", ".join(sorted(set(matched_tokens))[:4]),
                explanation="The URL combines account-action keywords (such as login, verify, or KYC) on a domain that is not on FraudShield's verified brand list.",
            )
        )

    # 10. Multi-hyphen domain or unusually long URL
    registered_label = labels[-2] if len(labels) >= 2 else ""
    if (registered_label.count("-") >= 2 or len(candidate) > 120) and not is_trusted_domain:
        indicators.append(
            Indicator(
                id="url_hyphen_or_length",
                title="Convoluted URL Structure",
                severity="low",
                weight=14,
                evidence=f"length={len(candidate)}, hyphens={registered_label.count('-')}",
                explanation="Multi-hyphenated domain names and overly long query strings are often generated programmatically to evade simple string filters.",
            )
        )

    meta = {
        "normalized_url": candidate,
        "scheme": scheme,
        "hostname": hostname,
        "is_trusted_brand_domain": is_trusted_domain,
        "https_note": (
            "HTTPS encrypts data in transit but does not prove a domain is trustworthy."
            if scheme == "https"
            else "No HTTPS encryption detected."
        ),
    }
    return indicators, meta


def _analyze_message_text(text: str) -> Tuple[List[Indicator], List[str]]:
    indicators: List[Indicator] = []
    lower = text.lower()

    # Extract any embedded URLs without fetching them
    extracted_urls: List[str] = []
    seen_urls: set[str] = set()
    for match in URL_EXTRACT_RE.finditer(text):
        u = match.group(0).rstrip(".,;:!?")
        if u not in seen_urls:
            seen_urls.add(u)
            extracted_urls.append(u)

    # 1. OTP / PIN / CVV / Password / Seed-Phrase harvesting
    otp_request = re.search(
        r"\b(share|send|tell|provide|forward|confirm|enter|reply\s+with|verify)\b.{0,45}\b(otp|one[- ]time\s+password|pin|cvv|mpin|password|passcode|6[- ]digit\s+code|seed\s+phrase)\b"
        r"|\b(otp|pin|cvv|mpin|passcode)\b.{0,40}\b(share|send|tell|agent|support|immediately|blocked|suspended)\b",
        lower,
    )
    if otp_request:
        indicators.append(
            Indicator(
                id="msg_otp_credential_harvest",
                title="OTP, PIN, or Secret Credential Request",
                severity="high",
                weight=48,
                evidence=otp_request.group(0)[:90],
                explanation="Legitimate banks, platforms, and support agents never ask you to share an OTP, PIN, CVV, or password via message, call, or external form.",
            )
        )

    # 2. Fake account suspension / KYC block threat
    suspension_threat = re.search(
        r"\b(account|netbanking|card|wallet|sim|upi|profile)\b.{0,45}\b(blocked|suspended|frozen|deactivated|closed|terminated|restricted|on\s+hold)\b"
        r"|\b(kyc|pan|aadhaar|re-?kyc)\b.{0,45}\b(incomplete|expired|pending|update\s+immediately|suspended|blocked)\b",
        lower,
    )
    if suspension_threat:
        indicators.append(
            Indicator(
                id="msg_account_suspension_threat",
                title="Account Suspension or KYC Threat",
                severity="high",
                weight=38,
                evidence=suspension_threat.group(0)[:90],
                explanation="Threatening imminent account closure or KYC deactivation is a high-frequency social-engineering tactic used to bypass critical thinking.",
            )
        )

    # 3. Advance-fee job / internship / prize / grant scam
    job_or_prize = re.search(
        r"\b(internship|intern\s+role|selected\s+for|offer\s+letter|job\s+offer|remote\s+role|stipend|congratulations|lottery|prize|winner|grant)\b",
        lower,
    )
    advance_fee = re.search(
        r"\b(registration\s+fee|security\s+fee|security\s+deposit|refundable\s+fee|processing\s+fee|onboarding\s+fee|laptop\s+deposit|verification\s+charge|training\s+fee|pay\b.{0,25}\b(?:upi|rs\.?|inr|₹|\$))\b",
        lower,
    )
    if job_or_prize and advance_fee:
        indicators.append(
            Indicator(
                id="msg_advance_fee_lure",
                title="Advance-Fee Internship, Job, or Prize Pattern",
                severity="high",
                weight=50,
                evidence=f"{job_or_prize.group(0)} + {advance_fee.group(0)}"[:90],
                explanation="Reputable employers and prize programs do not require candidates to pay refundable deposits, registration fees, or laptop security charges to unlock an offer.",
            )
        )
    elif advance_fee:
        indicators.append(
            Indicator(
                id="msg_upfront_fee_request",
                title="Upfront Fee or Deposit Request",
                severity="medium",
                weight=32,
                evidence=advance_fee.group(0)[:90],
                explanation="Requests for upfront registration, processing, or refundable security fees are strongly associated with advance-fee fraud.",
            )
        )

    # 4. Payment channel pressure (UPI / Gift Cards / Crypto)
    payment_pressure = re.search(
        r"\b(pay|send|transfer|deposit)\b.{0,40}\b(upi|gift\s*card|google\s*play|itunes|crypto|usdt|bitcoin|qr\s*code)\b"
        r"|\b(scan\s+qr\s+to\s+receive|accept\s+payment\s+by\s+entering\s+pin)\b",
        lower,
    )
    if payment_pressure:
        indicators.append(
            Indicator(
                id="msg_risky_payment_channel",
                title="Irreversible or High-Risk Payment Request",
                severity="medium",
                weight=30,
                evidence=payment_pressure.group(0)[:90],
                explanation="Scammers favour instant UPI transfers, gift cards, or crypto because transactions are difficult or impossible to reverse once sent.",
            )
        )

    # 5. Coercive urgency / countdown language
    urgency_match = re.search(
        r"\b(within\s+\d+\s*(?:hrs?|hours?|mins?|minutes?)|before\s+\d+\s*(?:am|pm)|urgent\s+action|act\s+now|immediately|last\s+warning|final\s+notice|avoid\s+suspension|expires?\s+today)\b",
        lower,
    )
    if urgency_match:
        # Mild standalone urgency stays LOW unless paired with threats, credentials, fees, or links.
        has_other_risk = bool(indicators or extracted_urls)
        indicators.append(
            Indicator(
                id="msg_urgency_pressure",
                title="Artificial Urgency or Time Pressure",
                severity="medium" if has_other_risk else "low",
                weight=20 if has_other_risk else 12,
                evidence=urgency_match.group(0)[:90],
                explanation="Time-boxed deadlines ('within 2 hours', 'before 6 PM', 'immediately') are engineered to rush decisions before you can verify through official channels.",
            )
        )

    # 6. Embedded URL analysis
    url_indicators_seen: set[str] = set()
    highest_url_score = 0
    for url_str in extracted_urls[:5]:
        u_inds, _ = _analyze_single_url(url_str)
        u_score = sum(i.weight for i in u_inds)
        highest_url_score = max(highest_url_score, u_score)
        for ind in u_inds:
            if ind.id not in url_indicators_seen:
                url_indicators_seen.add(ind.id)
                indicators.append(ind)

    if extracted_urls and highest_url_score >= 25 and any(
        i.id.startswith("msg_") for i in indicators
    ):
        indicators.append(
            Indicator(
                id="msg_lure_plus_risky_link",
                title="Social-Engineering Hook Paired with Risky Link",
                severity="high",
                weight=18,
                evidence=extracted_urls[0][:80],
                explanation="Combining urgent claims or threats inside a message with a suspicious link is a primary multi-channel phishing indicator.",
            )
        )

    return indicators, extracted_urls


def _build_recommendations(
    risk_level: RiskLevel,
    content_type: Literal["url", "message"],
    indicators: List[Indicator],
) -> List[str]:
    ids = {i.id for i in indicators}
    recs: List[str] = []

    if risk_level == "HIGH":
        recs.append("Do not click any embedded links, reply to the sender, or share personal details.")
        if "msg_otp_credential_harvest" in ids:
            recs.append("Never share OTPs, PINs, or CVV numbers. If you already disclosed credentials, freeze your card and reset banking passwords immediately.")
        if "msg_advance_fee_lure" in ids or "msg_upfront_fee_request" in ids or "msg_risky_payment_channel" in ids:
            recs.append("Do not pay registration, security, or verification fees via UPI, gift cards, or crypto—verify offers on the organization's official careers portal.")
        if "url_brand_impersonation" in ids or "url_ip_host" in ids:
            recs.append("Navigate directly to the service by typing its official domain into a fresh browser tab instead of following this link.")
        recs.append("Report the incident to your bank's fraud desk or national cybercrime helpline if money or credentials are at risk.")
    elif risk_level == "MEDIUM":
        recs.append("Pause and independently verify the sender or destination using an official app, website, or phone number from the back of your card.")
        if "url_shortener" in ids:
            recs.append("Avoid entering credentials or payment details after following shortened links unless you trust the sender and previewed the destination.")
        if content_type == "url":
            recs.append("Inspect the full root domain carefully before signing in; remember that HTTPS encryption alone does not verify who operates the site.")
        else:
            recs.append("Do not act on artificial deadlines; legitimate institutions give clear verification paths inside their official portal.")
    else:
        if content_type == "url":
            recs.append("No high-risk static URL anomalies were detected, though you should still confirm the root domain matches your intended service before entering credentials.")
        else:
            recs.append("No high-risk scam patterns were detected in this text. Continue verifying unexpected requests for money or sensitive codes through a second channel.")
        recs.append("Remember that static checks inspect lexical patterns only and cannot guarantee real-time site reputation.")

    return recs


def analyze_content(
    content: str,
    content_type: ContentType = "auto",
    storage_backend: str = "local_sqlite",
    analysis_mode: str = "python_heuristic_engine",
) -> Dict[str, Any]:
    """Analyze a suspicious URL or message statically and return structured verdict."""
    cleaned = (content or "").strip()
    if not cleaned:
        raise ValueError("Content must not be empty.")
    if len(cleaned) > 10000:
        raise ValueError("Content exceeds maximum allowed length of 10,000 characters.")

    resolved_type = _detect_content_type(cleaned, content_type)
    indicators: List[Indicator] = []
    extracted_urls: List[str] = []
    url_meta: Optional[Dict[str, Any]] = None

    if resolved_type == "url":
        indicators, url_meta = _analyze_single_url(cleaned)
        extracted_urls = [cleaned]
    else:
        indicators, extracted_urls = _analyze_message_text(cleaned)

    raw_score = sum(ind.weight for ind in indicators)
    risk_score = max(0, min(100, raw_score))

    if risk_score >= 60:
        risk_level: RiskLevel = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Sort indicators highest severity/weight first
    indicators.sort(key=lambda item: item.weight, reverse=True)

    if risk_level == "HIGH":
        summary = (
            f"High deception risk detected ({risk_score}/100) across {len(indicators)} "
            f"warning indicator{'s' if len(indicators) != 1 else ''}. Avoid interacting with this {resolved_type}."
        )
    elif risk_level == "MEDIUM":
        summary = (
            f"Moderate suspicion ({risk_score}/100) based on {len(indicators)} "
            f"anomaly indicator{'s' if len(indicators) != 1 else ''}. Verify independently before acting."
        )
    else:
        if url_meta and url_meta.get("is_trusted_brand_domain"):
            summary = (
                f"Low static risk ({risk_score}/100). Host '{url_meta['hostname']}' matches a verified official domain hierarchy with no lexical spoofing indicators."
            )
        elif indicators:
            summary = (
                f"Low risk ({risk_score}/100). Minor signals noted, without strong phishing, credential harvesting, or advance-fee indicators."
            )
        else:
            summary = (
                f"Low risk ({risk_score}/100). No known scam patterns or deceptive URL anomalies were triggered by static inspection."
            )

    now = datetime.now(timezone.utc)
    scan_id = f"FS-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

    return {
        "scan_id": scan_id,
        "timestamp": now.isoformat(),
        "content_type": resolved_type,
        "input_preview": cleaned[:180] + ("..." if len(cleaned) > 180 else ""),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "summary": summary,
        "indicators": [asdict(ind) for ind in indicators],
        "recommendations": _build_recommendations(risk_level, resolved_type, indicators),
        "extracted_urls": extracted_urls,
        "url_metadata": url_meta,
        "analysis_mode": analysis_mode,
        "storage_backend": storage_backend,
        "limitations_note": (
            "Static lexical and pattern analysis only. URLs are never opened or fetched; "
            "no live external reputation lookup or WHOIS query was performed."
        ),
    }


def _cli_main() -> None:
    """Allow direct JSON stdin/stdout invocation from Node Express bridge."""
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        content = str(payload.get("content", ""))
        content_type = payload.get("content_type", "auto")
        if content_type not in ("auto", "url", "message"):
            content_type = "auto"
        storage_backend = str(payload.get("storage_backend", "local_sqlite"))
        result = analyze_content(
            content=content,
            content_type=content_type,
            storage_backend=storage_backend,
            analysis_mode="python_heuristic_engine",
        )
        sys.stdout.write(json.dumps(result))
    except ValueError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}))
        sys.exit(2)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(json.dumps({"error": f"Engine failure: {exc}"}))
        sys.exit(1)


if __name__ == "__main__":
    _cli_main()
