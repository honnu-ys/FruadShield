import { useMemo, useState } from 'react';
import { Info } from 'lucide-react';

interface MessageTriggerHighlighterProps {
  text: string;
}

type TacticCategory = 'urgency' | 'financial' | 'cta';

interface TriggerMatch {
  start: number;
  end: number;
  phrase: string;
  category: TacticCategory;
  label: string;
  explanation: string;
}

const TACTIC_PATTERNS: Array<{
  regex: RegExp;
  category: TacticCategory;
  label: string;
  explanation: string;
}> = [
  {
    regex: /\b(urgent|within\s+\d+\s*(?:hrs?|hours?|mins?|minutes?)|before\s+\d+\s*(?:am|pm)|immediately|last\s+warning|final\s+notice|avoid\s+suspension|expires?\s+today|(?:account|netbanking|card|wallet|sim|upi)\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated|closed)|incomplete\s+kyc)\b/gi,
    category: 'urgency',
    label: 'Urgency / Fear',
    explanation: 'Applies artificial countdown pressure or threat of account loss to force quick action without verifying.',
  },
  {
    regex: /\b(6[- ]digit\s+otp|otp|one[- ]time\s+password|debit\s+card\s+pin|mpin|cvv|pin|pan|seed\s+phrase|registration\s+fee|security\s+fee|security\s+deposit|refundable(?:\s+registration)?\s+fee|processing\s+fee|rs\.?\s*[\d,]+|₹\s*[\d,]+|via\s+upi|gift\s*card|stipend)\b/gi,
    category: 'financial',
    label: 'Financial / Credential Harvest',
    explanation: 'Requests sensitive authentication codes, identity documents, or upfront payments over hard-to-reverse channels.',
  },
  {
    regex: /\b(share\s+the\s+6[- ]digit\s+otp|share\s+(?:your\s+)?otp|send\s+(?:your\s+)?otp|update\s+your\s+pan|click\s+https?:\/\/[^\s]+|pay\s+a\s+refundable|confirm\s+your\s+offer\s+letter|https?:\/\/[^\s]+)\b/gi,
    category: 'cta',
    label: 'Suspicious Call-to-Action',
    explanation: 'Directs the recipient to click an unverified link, disclose credentials to a support agent, or complete an upfront transfer.',
  },
];

const TACTIC_STYLES: Record<TacticCategory, { chip: string; mark: string }> = {
  urgency: {
    chip: 'text-[#FF704D]',
    mark: 'bg-[#FF704D]/20 text-[#E9E4D9] border-b-2 border-[#FF704D]',
  },
  financial: {
    chip: 'text-[#F5B749]',
    mark: 'bg-[#F5B749]/20 text-[#E9E4D9] border-b-2 border-[#F5B749]',
  },
  cta: {
    chip: 'text-[#83D6C5]',
    mark: 'bg-[#83D6C5]/20 text-[#E9E4D9] border-b-2 border-[#83D6C5]',
  },
};

export function MessageTriggerHighlighter({ text }: MessageTriggerHighlighterProps) {
  const matches = useMemo(() => {
    const raw: TriggerMatch[] = [];
    for (const rule of TACTIC_PATTERNS) {
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      for (const m of text.matchAll(re)) {
        if (m.index === undefined) continue;
        raw.push({
          start: m.index,
          end: m.index + m[0].length,
          phrase: m[0],
          category: rule.category,
          label: rule.label,
          explanation: rule.explanation,
        });
      }
    }
    raw.sort((a, b) => a.start - b.start || b.end - a.end);

    // Filter overlaps cleanly
    const nonOverlapping: TriggerMatch[] = [];
    let cursor = 0;
    for (const item of raw) {
      if (item.start >= cursor) {
        nonOverlapping.push(item);
        cursor = item.end;
      }
    }
    return nonOverlapping;
  }, [text]);

  const [selectedMatch, setSelectedMatch] = useState<TriggerMatch | null>(() => matches[0] || null);

  const segments = useMemo(() => {
    const parts: Array<{ text: string; match?: TriggerMatch }> = [];
    let pos = 0;
    for (const m of matches) {
      if (m.start > pos) {
        parts.push({ text: text.slice(pos, m.start) });
      }
      parts.push({ text: text.slice(m.start, m.end), match: m });
      pos = m.end;
    }
    if (pos < text.length) {
      parts.push({ text: text.slice(pos) });
    }
    return parts;
  }, [text, matches]);

  if (matches.length === 0) {
    return null;
  }

  return (
    <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
            Highlighted Evidence &amp; Manipulation Triggers
          </h3>
          <p className="mt-0.5 text-xs text-[#9299A5]">
            Hover or select any highlighted phrase to inspect the psychological tactic detected.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 font-mono text-[11px]">
          <span className="text-[#FF704D]">Urgency / Fear</span>
          <span className="text-[#F5B749]">Financial / Credential</span>
          <span className="text-[#83D6C5]">Call-to-Action</span>
        </div>
      </div>

      <div className="mt-4 rounded-lg border border-[#252B35] bg-[#101319] p-4 font-mono text-xs leading-7 text-[#E9E4D9]">
        {segments.map((seg, i) =>
          seg.match ? (
            <button
              key={i}
              type="button"
              onMouseEnter={() => setSelectedMatch(seg.match!)}
              onClick={() => setSelectedMatch(seg.match!)}
              title={`${seg.match.label}: ${seg.match.explanation}`}
              className={`mx-0.5 inline rounded-sm px-1.5 py-0.5 font-semibold transition-opacity cursor-pointer ${
                TACTIC_STYLES[seg.match.category].mark
              }`}
            >
              {seg.text}
            </button>
          ) : (
            <span key={i}>{seg.text}</span>
          )
        )}
      </div>

      {selectedMatch && (
        <div className="mt-4 flex items-start gap-3 rounded-lg border border-[#252B35] bg-[#101319] p-4">
          <Info className={`mt-0.5 h-4 w-4 shrink-0 ${TACTIC_STYLES[selectedMatch.category].chip}`} />
          <div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <span className={`font-semibold ${TACTIC_STYLES[selectedMatch.category].chip}`}>
                {selectedMatch.label}
              </span>
              <span aria-hidden="true" className="text-[#9299A5]">·</span>
              <span className="text-[#E9E4D9]">&ldquo;{selectedMatch.phrase}&rdquo;</span>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#9299A5]">{selectedMatch.explanation}</p>
          </div>
        </div>
      )}
    </div>
  );
}
