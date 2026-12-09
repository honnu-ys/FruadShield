import { useState } from 'react';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import type { ScanResult } from '../types/fraud';

interface ThreatVerdictCardProps {
  result: ScanResult;
}

function generateSafeVerificationSteps(result: ScanResult): string[] {
  const text = result.input_preview.toLowerCase();
  const ids = new Set(result.indicators.map((i) => i.id));

  if (
    ids.has('msg_otp_credential_harvest') ||
    ids.has('msg_account_suspension_threat') ||
    /bank|hdfc|sbi|icici|kyc|netbanking|card|otp/.test(text)
  ) {
    return [
      'Do not call any phone number or open any link inside the SMS or message.',
      'Call the official toll-free customer service number printed on the back of your debit/credit card or check inside your official bank mobile app.',
      'If an OTP or card PIN was already shared, temporarily freeze your card immediately via your official bank app.',
    ];
  }

  if (
    ids.has('msg_advance_fee_lure') ||
    ids.has('msg_upfront_fee_request') ||
    /intern|job|offer|stipend|registration fee/.test(text)
  ) {
    return [
      'Do not transfer registration, laptop security, or verification deposits via UPI or QR code.',
      'Verify the recruiter email domain and open role directly on the company official careers website.',
      'Request official HR communication from a verified corporate email domain before sharing identity documents.',
    ];
  }

  return [
    'Pause before tapping any embedded links or scanning payment QR codes.',
    'Open a fresh browser tab and type the organization official domain directly to confirm any account notice.',
    'Save a screenshot of the message and sender handle if you plan to file a cybercrime or platform report.',
  ];
}

export function ThreatVerdictCard({ result }: ThreatVerdictCardProps) {
  const [copiedVerdict, setCopiedVerdict] = useState(false);
  const [copiedSteps, setCopiedSteps] = useState(false);

  const safeSteps = generateSafeVerificationSteps(result);
  const showSafeReplySteps = result.risk_level === 'MEDIUM' || result.risk_level === 'HIGH';

  const formattedVerdict = [
    `FRAUDSHIELD THREAT VERDICT`,
    `Scan ID: ${result.scan_id}`,
    `Timestamp: ${result.timestamp}`,
    `Risk Verdict: ${result.risk_level} (${result.risk_score}/100)`,
    `Engine Mode: ${result.analysis_mode === 'local_demo_fallback' ? 'LOCAL DEMO' : result.analysis_mode}`,
    `Key Red Flags:`,
    ...(result.indicators.length
      ? result.indicators.slice(0, 5).map((i) => `• ${i.title} (+${i.weight})`)
      : ['• No high-risk lexical indicators detected']),
    `Target Excerpt: ${result.input_preview}`,
  ].join('\n');

  const handleCopyVerdict = async () => {
    try {
      await navigator.clipboard.writeText(formattedVerdict);
      setCopiedVerdict(true);
      setTimeout(() => setCopiedVerdict(false), 2000);
    } catch {
      setCopiedVerdict(false);
    }
  };

  const handleCopySteps = async () => {
    try {
      await navigator.clipboard.writeText(safeSteps.map((s, idx) => `${idx + 1}. ${s}`).join('\n'));
      setCopiedSteps(true);
      setTimeout(() => setCopiedSteps(false), 2000);
    } catch {
      setCopiedSteps(false);
    }
  };

  return (
    <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#252B35] pb-4">
        <div>
          <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
            Shareable Threat Verdict Card
          </h3>
          <p className="mt-0.5 text-xs text-[#9299A5]">
            Formatted summary ready for WhatsApp warnings, internal escalation, or cybercrime reporting.
          </p>
        </div>

        <button
          type="button"
          onClick={handleCopyVerdict}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#E9E4D9] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-white transition-colors cursor-pointer"
        >
          {copiedVerdict ? <Check className="h-3.5 w-3.5 text-[#101319]" /> : <Copy className="h-3.5 w-3.5" />}
          <span>{copiedVerdict ? 'Copied Verdict Summary' : 'Copy Verdict Summary'}</span>
        </button>
      </div>

      <pre className="overflow-x-auto rounded-lg border border-[#252B35] bg-[#101319] p-4 font-mono text-xs leading-relaxed text-[#E9E4D9] whitespace-pre-wrap">
        {formattedVerdict}
      </pre>

      {showSafeReplySteps && (
        <div className="rounded-lg border border-[#83D6C5]/35 bg-[#101319] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#83D6C5]" />
              <h4 className="font-display text-sm font-semibold text-[#E9E4D9]">
                Safe Verification Protocol
              </h4>
            </div>
            <button
              type="button"
              onClick={handleCopySteps}
              className="inline-flex items-center gap-1.5 font-mono text-xs text-[#83D6C5] hover:text-[#E9E4D9] transition-colors cursor-pointer"
            >
              {copiedSteps ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedSteps ? 'Copied Steps' : 'Copy Steps'}</span>
            </button>
          </div>

          <ul className="mt-3 space-y-2">
            {safeSteps.map((step, i) => (
              <li key={i} className="flex items-start gap-2.5 text-xs leading-relaxed text-[#E9E4D9]/90">
                <span className="font-mono text-[#83D6C5] tabular-nums">0{i + 1}.</span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
