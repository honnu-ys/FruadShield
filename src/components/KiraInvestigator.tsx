import { useState } from 'react';
import { ShieldAlert, ShieldCheck, ScanSearch } from 'lucide-react';
import { motion } from 'motion/react';
import type { RiskLevel } from '../types/fraud';

export type KiraState = 'idle' | 'scanning' | 'low' | 'medium' | 'high';

const KIRA_IMAGES = {
  hero: '/src/assets/images/kira_hero_investigator_1796838394580.jpg',
  neutral: '/src/assets/images/kira_neutral_scan_1796838393775.jpg',
  alert: '/src/assets/images/kira_alert_high_1796838394541.jpg',
  safe: '/src/assets/images/kira_safe_mint_1796838394114.jpg',
};

export function riskToKiraState(riskLevel?: RiskLevel | null, isScanning = false): KiraState {
  if (isScanning) return 'scanning';
  if (riskLevel === 'HIGH') return 'high';
  if (riskLevel === 'MEDIUM') return 'medium';
  if (riskLevel === 'LOW') return 'low';
  return 'idle';
}

interface KiraHeroPanelProps {
  onQuickScanClick: () => void;
}

export function KiraHeroPanel({ onQuickScanClick }: KiraHeroPanelProps) {
  const [imgError, setImgError] = useState(false);

  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
      className="relative overflow-hidden rounded-xl border border-[#252B35] bg-[#171B22]"
    >
      <div className="relative aspect-[3/4] w-full overflow-hidden bg-[#101319]">
        {!imgError ? (
          <img
            src={KIRA_IMAGES.hero}
            alt="KIRA, FraudShield digital threat investigator examining holographic link telemetry"
            referrerPolicy="no-referrer"
            onError={() => setImgError(true)}
            className="h-full w-full object-cover object-top"
          />
        ) : (
          <div className="flex h-full w-full flex-col items-center justify-center bg-[#171B22] p-8 text-center">
            <ScanSearch className="h-12 w-12 text-[#83D6C5]" />
            <p className="mt-4 font-display text-lg font-semibold text-[#E9E4D9]">KIRA Investigation Unit</p>
            <p className="mt-1 text-sm text-[#9299A5]">Static lexical &amp; social-engineering inspection</p>
          </div>
        )}

        {/* Restrained holographic scanning sweep */}
        <motion.div
          aria-hidden="true"
          animate={{ y: ['0%', '100%', '0%'] }}
          transition={{ duration: 6.5, repeat: Infinity, ease: 'easeInOut' }}
          className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-[#83D6C5]/75 to-transparent"
        />

        {/* Measured bottom scrim for legibility */}
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-44 bg-gradient-to-t from-[#101319] via-[#101319]/85 to-transparent" />

        <div className="absolute inset-x-0 bottom-0 p-5 sm:p-6">
          <div className="flex items-center justify-between gap-4 border-t border-[#252B35]/80 pt-4">
            <div className="min-w-0">
              <p className="font-display text-sm font-semibold text-[#E9E4D9]">
                KIRA · Threat Investigator
              </p>
              <p className="mt-0.5 text-xs text-[#9299A5]">
                Static URL parsing · Social-engineering pattern match
              </p>
            </div>
            <button
              type="button"
              onClick={onQuickScanClick}
              className="rounded-md border border-[#83D6C5]/40 bg-[#101319]/90 px-3 py-1.5 font-mono text-xs text-[#83D6C5] whitespace-nowrap shrink-0 transition-colors hover:border-[#83D6C5] cursor-pointer"
            >
              Launch Scan
            </button>
          </div>
        </div>
      </div>
    </motion.div>
  );
}

interface KiraAssistantCardProps {
  state: KiraState;
  headline?: string;
  guidance: string;
  compact?: boolean;
}

export function KiraAssistantCard({ state, headline, guidance, compact = false }: KiraAssistantCardProps) {
  const [imgError, setImgError] = useState(false);

  const imageSrc =
    state === 'high'
      ? KIRA_IMAGES.alert
      : state === 'low'
        ? KIRA_IMAGES.safe
        : KIRA_IMAGES.neutral;

  const stateMeta = {
    idle: {
      label: 'Standby',
      color: 'text-[#83D6C5]',
      border: 'border-[#252B35]',
      defaultTitle: 'KIRA · Ready to Inspect',
      Icon: ScanSearch,
    },
    scanning: {
      label: 'Analysing',
      color: 'text-[#83D6C5]',
      border: 'border-[#83D6C5]/50',
      defaultTitle: 'KIRA · Scanning Input',
      Icon: ScanSearch,
    },
    low: {
      label: 'Low Risk',
      color: 'text-[#83D6C5]',
      border: 'border-[#83D6C5]/40',
      defaultTitle: 'KIRA · Low Risk Assessment',
      Icon: ShieldCheck,
    },
    medium: {
      label: 'Caution',
      color: 'text-[#F5B749]',
      border: 'border-[#F5B749]/45',
      defaultTitle: 'KIRA · Verification Advised',
      Icon: ShieldAlert,
    },
    high: {
      label: 'High Risk',
      color: 'text-[#FF704D]',
      border: 'border-[#FF704D]/55',
      defaultTitle: 'KIRA · Threat Warning',
      Icon: ShieldAlert,
    },
  }[state];

  const StateIcon = stateMeta.Icon;

  return (
    <motion.aside
      layout
      className={`rounded-xl border ${stateMeta.border} bg-[#171B22] p-4 transition-colors duration-200`}
    >
      <div className="flex items-start gap-4">
        <div className={`relative shrink-0 overflow-hidden rounded-lg border border-[#252B35] bg-[#101319] ${compact ? 'h-16 w-16' : 'h-20 w-20'}`}>
          {!imgError ? (
            <img
              src={imageSrc}
              alt={`KIRA analyst portrait in ${state} state`}
              referrerPolicy="no-referrer"
              onError={() => setImgError(true)}
              className="h-full w-full object-cover object-top"
            />
          ) : (
            <div className="flex h-full w-full items-center justify-center">
              <StateIcon className={`h-7 w-7 ${stateMeta.color}`} />
            </div>
          )}

          {state === 'scanning' && (
            <motion.div
              aria-hidden="true"
              animate={{ y: ['-10%', '110%'] }}
              transition={{ duration: 1.4, repeat: Infinity, ease: 'linear' }}
              className="pointer-events-none absolute inset-x-0 h-[2px] bg-[#83D6C5]"
            />
          )}
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-display text-sm font-semibold text-[#E9E4D9] truncate">
              {headline || stateMeta.defaultTitle}
            </h3>
            <span className={`inline-flex items-center gap-1 font-mono text-[11px] font-medium whitespace-nowrap shrink-0 ${stateMeta.color}`}>
              <StateIcon className="h-3.5 w-3.5" />
              {stateMeta.label}
            </span>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-[#9299A5]">{guidance}</p>
        </div>
      </div>
    </motion.aside>
  );
}
