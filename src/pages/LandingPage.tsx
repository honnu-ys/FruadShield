import { ArrowRight } from 'lucide-react';
import { motion } from 'motion/react';
import { KiraHeroPanel } from '../components/KiraInvestigator';
import type { AppPage } from '../components/Navbar';

interface LandingPageProps {
  onNavigate: (page: AppPage) => void;
}

const PARTICLES = [
  { x: '12%', y: '18%', delay: 0 },
  { x: '28%', y: '68%', delay: 1.2 },
  { x: '46%', y: '26%', delay: 0.6 },
  { x: '68%', y: '74%', delay: 1.8 },
  { x: '84%', y: '22%', delay: 0.9 },
  { x: '91%', y: '56%', delay: 1.5 },
];

const HOW_IT_WORKS_STEPS = [
  {
    step: '01',
    title: 'Submit Link or Message',
    description:
      'Paste any suspicious URL, SMS, WhatsApp forward, or payment request. Links are inspected lexically and are never opened.',
  },
  {
    step: '02',
    title: 'Inspect Anatomy & Triggers',
    description:
      'Review color-coded URL segments, inline manipulation highlights, and transparent score weights from 0 to 100.',
  },
  {
    step: '03',
    title: 'Verify & Trace Evidence',
    description:
      'Follow tailored safety verification steps, export a shareable Threat Verdict Card, or issue a Permanent Fund Token for complaint tracing.',
  },
];

export function LandingPage({ onNavigate }: LandingPageProps) {
  const scrollToHowItWorks = () => {
    document.getElementById('how-it-works')?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div className="relative overflow-hidden">
      {/* Focused Hero Section */}
      <section className="relative border-b border-[#252B35] bg-[#101319] py-16 sm:py-20 lg:py-24">
        <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden">
          {PARTICLES.map((p, idx) => (
            <motion.span
              key={idx}
              style={{ left: p.x, top: p.y }}
              animate={{ opacity: [0.15, 0.45, 0.15], y: [0, -10, 0] }}
              transition={{ duration: 6 + idx, repeat: Infinity, delay: p.delay, ease: 'easeInOut' }}
              className="absolute h-1 w-1 rounded-full bg-[#83D6C5]"
            />
          ))}
        </div>

        <div className="relative mx-auto grid max-w-7xl items-center gap-12 px-6 lg:grid-cols-12">
          {/* LEFT: Editorial Proposition */}
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
            className="lg:col-span-7"
          >
            <p className="font-mono text-xs font-medium tracking-[0.18em] text-[#83D6C5]">
              DIGITAL THREAT INTELLIGENCE
            </p>

            <h1 className="mt-4 font-display text-[clamp(2.25rem,4.2vw,3.75rem)] font-bold leading-[1.06] tracking-tight text-[#E9E4D9] text-balance">
              THE INTERNET ISN&apos;T ALWAYS WHAT IT SEEMS.
            </h1>

            <p className="mt-6 max-w-2xl font-display text-lg font-medium text-[#E9E4D9]/90 sm:text-xl">
              Detect digital deception before it becomes your next mistake.
            </p>

            <p className="mt-3 max-w-xl text-base leading-relaxed text-[#9299A5]">
              FraudShield analyses suspicious links, messages and payment requests to help you identify potential scams and make safer digital decisions.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="inline-flex items-center gap-2 rounded-md bg-[#FF704D] px-6 py-3 text-sm font-semibold tracking-wide text-[#101319] whitespace-nowrap transition-colors duration-150 hover:bg-[#ff8566] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E9E4D9]"
              >
                <span>SCAN A THREAT</span>
                <ArrowRight className="h-4 w-4" />
              </button>

              <button
                type="button"
                onClick={scrollToHowItWorks}
                className="inline-flex items-center gap-2 rounded-md border border-[#252B35] bg-[#171B22] px-6 py-3 text-sm font-medium tracking-wide text-[#E9E4D9] whitespace-nowrap transition-colors duration-150 hover:border-[#9299A5] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#83D6C5]"
              >
                EXPLORE PROTECTION
              </button>
            </div>

            <div className="mt-10 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-[#252B35] pt-6 text-xs text-[#9299A5]">
              <span>Static URL parsing (never fetched)</span>
              <span aria-hidden="true">·</span>
              <span>Explainable risk scoring (0–100)</span>
              <span aria-hidden="true">·</span>
              <span>Permanent Fund Token attribution</span>
            </div>
          </motion.div>

          {/* RIGHT: Original KIRA Investigation Panel */}
          <div className="lg:col-span-5">
            <KiraHeroPanel onQuickScanClick={() => onNavigate('scanner')} />
          </div>
        </div>
      </section>

      {/* Clean 3-Step "How It Works" Strip */}
      <section id="how-it-works" className="bg-[#101319] py-16 sm:py-20">
        <div className="mx-auto max-w-7xl px-6">
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div>
              <p className="font-mono text-xs tracking-wider text-[#83D6C5]">How It Works</p>
              <h2 className="mt-2 font-display text-2xl font-bold tracking-tight text-[#E9E4D9] sm:text-3xl">
                Three steps from suspicious input to verified evidence
              </h2>
            </div>

            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => onNavigate('dashboard')}
                className="rounded-md border border-[#252B35] bg-[#171B22] px-4 py-2 text-xs font-medium text-[#E9E4D9] hover:border-[#83D6C5] transition-colors cursor-pointer"
              >
                View Dashboard
              </button>
              <button
                type="button"
                onClick={() => onNavigate('cases')}
                className="rounded-md border border-[#252B35] bg-[#171B22] px-4 py-2 text-xs font-medium text-[#E9E4D9] hover:border-[#83D6C5] transition-colors cursor-pointer"
              >
                Open Fund Token Cases
              </button>
            </div>
          </div>

          <div className="mt-10 grid gap-6 md:grid-cols-3">
            {HOW_IT_WORKS_STEPS.map((item) => (
              <div
                key={item.step}
                className="rounded-xl border border-[#252B35] bg-[#171B22] p-6"
              >
                <span className="font-mono text-xs font-semibold text-[#83D6C5]">
                  {item.step}.
                </span>
                <h3 className="mt-3 font-display text-lg font-semibold text-[#E9E4D9]">
                  {item.title}
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-[#9299A5]">
                  {item.description}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
