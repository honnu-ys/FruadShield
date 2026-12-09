import { useState } from 'react';
import { ChevronDown, ChevronUp, CheckCircle2, XCircle, ArrowRight } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { KiraAssistantCard } from '../components/KiraInvestigator';
import type { AppPage } from '../components/Navbar';

interface AwarenessPageProps {
  onNavigate: (page: AppPage) => void;
}

interface LearningCardItem {
  id: string;
  number: string;
  title: string;
  summary: string;
  disguise: string;
  verification: string;
  example: string;
}

const LEARNING_CARDS: LearningCardItem[] = [
  {
    id: 'subdomain-mask',
    number: '01',
    title: 'Subdomain & Brand Lookalike Spoofing',
    summary: 'Attackers place familiar brand names on the left side of a URL while the real domain sits on the right.',
    disguise:
      'In secure.login.verify.account.example-portal.ru, your eyes read "secure.login.verify", while the actual controlling domain is example-portal.ru.',
    verification:
      'Always read the domain immediately preceding the first single slash (/). Official AWS sign-in uses aws.amazon.com—never aws-login-verify.top.',
    example: 'https://secure.login.verify.account.update-billing.example-portal.ru/auth',
  },
  {
    id: 'otp-panic',
    number: '02',
    title: 'OTP & KYC Suspension Urgency',
    summary: 'Countdown threats force panic so you hand over one-time passwords before verifying.',
    disguise:
      'Messages claim your netbanking or SIM will be blocked in 2 hours unless you share a 6-digit OTP or click an unverified KYC update link.',
    verification:
      'Legitimate banks never request OTPs, PINs, or CVV numbers over SMS, WhatsApp, or phone support. Open your official bank app directly instead.',
    example: 'URGENT: Account blocked in 2 hours. Share 6-digit OTP with support immediately.',
  },
  {
    id: 'internship-fee',
    number: '03',
    title: 'Advance-Fee Internship & Job Offers',
    summary: 'Fake HR recruiters target students with high-stipend offers requiring a refundable deposit.',
    disguise:
      'Claiming you are selected for a top-company remote internship, then demanding ₹1,500–₹3,000 via UPI for "laptop security" or "registration" before 6 PM.',
    verification:
      'Authentic employers never charge candidates a registration or equipment deposit to issue an offer letter. Confirm via the official careers domain.',
    example: 'Selected for Remote Intern role. Pay refundable Rs 1,999 registration fee via UPI.',
  },
  {
    id: 'https-myth',
    number: '04',
    title: 'Why the Padlock (HTTPS) Is Not Proof of Trust',
    summary: 'Modern phishing kits automatically provision free TLS certificates within seconds.',
    disguise:
      'Users assume https:// and the browser padlock guarantee a website is legitimate and operated by the named brand.',
    verification:
      'HTTPS only encrypts traffic between your browser and whichever server owns that domain—even if that server belongs to a scammer.',
    example: 'https://paypal-security-confirm.xyz/login (Encrypted, yet spoofed)',
  },
];

interface PracticeScenario {
  id: string;
  prompt: string;
  options: Array<{ label: string; isCorrect: boolean; feedback: string }>;
}

const PRACTICE_CHECKS: PracticeScenario[] = [
  {
    id: 'q1',
    prompt: 'You receive: "https://signin.aws.amazon.com/console". Which statement is accurate?',
    options: [
      {
        label: 'Safe domain hierarchy — root domain is amazon.com under aws.amazon.com.',
        isCorrect: true,
        feedback: 'Correct. Even though "signin" appears in the host, the registered root domain is amazon.com.',
      },
      {
        label: 'Phishing — any URL containing the word "signin" is malicious.',
        isCorrect: false,
        feedback: 'Incorrect. Keyword matching alone causes false positives; always inspect the root domain.',
      },
    ],
  },
  {
    id: 'q2',
    prompt: 'A recruiter emails an offer letter demanding a ₹1,999 refundable security fee via UPI before 6 PM. What should you do?',
    options: [
      {
        label: 'Pay immediately since the fee is labeled refundable.',
        isCorrect: false,
        feedback: 'Incorrect. "Refundable registration/security fees" for jobs or internships are classic advance-fee scams.',
      },
      {
        label: 'Refuse payment and verify directly on the company official careers portal.',
        isCorrect: true,
        feedback: 'Correct. Legitimate employers never collect upfront deposits via UPI to confirm an offer.',
      },
    ],
  },
  {
    id: 'q3',
    prompt: 'A link uses http://185.220.101.44/auth/login.php for courier customs clearance. What is the clearest warning sign?',
    options: [
      {
        label: 'It uses a raw IP address host instead of a verified company domain.',
        isCorrect: true,
        feedback: 'Correct. Customer portals rarely authenticate users via bare IP literals.',
      },
      {
        label: 'It ends in .php, which automatically means malware.',
        isCorrect: false,
        feedback: 'Incorrect. File extensions like .php are normal; the critical anomaly is authenticating on a bare IP address.',
      },
    ],
  },
];

export function AwarenessPage({ onNavigate }: AwarenessPageProps) {
  const [expandedId, setExpandedId] = useState<string>(LEARNING_CARDS[0].id);
  const [answers, setAnswers] = useState<Record<string, number>>({});

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      <div className="grid gap-8 border-b border-[#252B35] pb-8 lg:grid-cols-12 lg:items-center">
        <div className="lg:col-span-7">
          <p className="font-mono text-xs tracking-wider text-[#83D6C5]">Cyber Awareness</p>
          <h1 className="mt-1.5 font-display text-3xl font-bold tracking-tight text-[#E9E4D9]">
            Recognize Social Engineering Before You Click
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#9299A5]">
            Automated scanners catch known lexical patterns, while human judgment stops novel manipulation. Review the patterns below with KIRA.
          </p>
        </div>

        <div className="lg:col-span-5">
          <KiraAssistantCard
            state="low"
            headline="KIRA · Field Tip"
            guidance="Pause whenever a message combines an artificial countdown ('within 2 hours') with a request for credentials, UPI payments, or an unverified link."
          />
        </div>
      </div>

      {/* Interactive Learning Cards */}
      <section className="mt-10">
        <h2 className="font-display text-xl font-bold text-[#E9E4D9]">
          Core Deception Patterns
        </h2>
        <p className="mt-1 text-xs text-[#9299A5]">
          Select any card to inspect how attackers disguise the lure and how to verify safely.
        </p>

        <div className="mt-6 grid gap-4 md:grid-cols-2">
          {LEARNING_CARDS.map((card) => {
            const isOpen = expandedId === card.id;
            return (
              <div
                key={card.id}
                className="rounded-xl border border-[#252B35] bg-[#171B22] transition-colors hover:border-[#9299A5]/50"
              >
                <button
                  type="button"
                  onClick={() => setExpandedId(isOpen ? '' : card.id)}
                  className="flex w-full items-start justify-between gap-4 p-5 text-left cursor-pointer"
                >
                  <div>
                    <span className="font-mono text-xs text-[#83D6C5]">{card.number}.</span>
                    <h3 className="mt-1 font-display text-base font-semibold text-[#E9E4D9]">
                      {card.title}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-[#9299A5]">{card.summary}</p>
                  </div>
                  <span className="mt-1 shrink-0 text-[#9299A5]">
                    {isOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                  </span>
                </button>

                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div
                      initial={{ opacity: 0, height: 0 }}
                      animate={{ opacity: 1, height: 'auto' }}
                      exit={{ opacity: 0, height: 0 }}
                      transition={{ duration: 0.2 }}
                      className="overflow-hidden border-t border-[#252B35]"
                    >
                      <div className="space-y-3 p-5 text-xs leading-relaxed">
                        <div>
                          <p className="font-mono text-[11px] text-[#FF704D]">How Scammers Disguise It</p>
                          <p className="mt-1 text-[#E9E4D9]/90">{card.disguise}</p>
                        </div>
                        <div>
                          <p className="font-mono text-[11px] text-[#83D6C5]">How to Verify Safely</p>
                          <p className="mt-1 text-[#E9E4D9]/90">{card.verification}</p>
                        </div>
                        <div className="rounded-md border border-[#252B35] bg-[#101319] p-3 font-mono text-[11px] break-all text-[#9299A5]">
                          Example: {card.example}
                        </div>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            );
          })}
        </div>
      </section>

      {/* Interactive Spot-the-Scam Exercise */}
      <section className="mt-12 rounded-xl border border-[#252B35] bg-[#171B22] p-6">
        <div className="flex flex-col justify-between gap-4 border-b border-[#252B35] pb-4 sm:flex-row sm:items-center">
          <div>
            <h2 className="font-display text-xl font-bold text-[#E9E4D9]">
              Quick Verification Drill
            </h2>
            <p className="mt-1 text-xs text-[#9299A5]">
              Test your judgment against three realistic scenarios.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] cursor-pointer self-start sm:self-auto"
          >
            <span>Open Live Scanner</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="mt-6 space-y-6">
          {PRACTICE_CHECKS.map((q, qIdx) => {
            const selectedIdx = answers[q.id];
            const selectedOpt = selectedIdx !== undefined ? q.options[selectedIdx] : null;
            return (
              <div key={q.id} className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                <p className="text-sm font-medium text-[#E9E4D9]">
                  <span className="font-mono text-xs text-[#83D6C5] mr-2">0{qIdx + 1}.</span>
                  {q.prompt}
                </p>

                <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
                  {q.options.map((opt, optIdx) => {
                    const isPicked = selectedIdx === optIdx;
                    return (
                      <button
                        key={optIdx}
                        type="button"
                        onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                        className={`rounded-md border p-3 text-left text-xs transition-colors cursor-pointer ${
                          isPicked
                            ? opt.isCorrect
                              ? 'border-[#83D6C5] bg-[#83D6C5]/10 text-[#E9E4D9]'
                              : 'border-[#FF704D] bg-[#FF704D]/10 text-[#E9E4D9]'
                            : 'border-[#252B35] bg-[#171B22] text-[#9299A5] hover:text-[#E9E4D9]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>

                {selectedOpt && (
                  <div
                    className={`mt-3 flex items-start gap-2 text-xs ${
                      selectedOpt.isCorrect ? 'text-[#83D6C5]' : 'text-[#FF704D]'
                    }`}
                  >
                    {selectedOpt.isCorrect ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    )}
                    <span>{selectedOpt.feedback}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
