import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Flag,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { KiraAssistantCard, riskToKiraState } from '../components/KiraInvestigator';
import { MessageTriggerHighlighter } from '../components/MessageTriggerHighlighter';
import { RiskMeter } from '../components/RiskMeter';
import { ThreatVerdictCard } from '../components/ThreatVerdictCard';
import { UrlAnatomyXRay } from '../components/UrlAnatomyXRay';
import {
  ApiConnectionError,
  fetchScanHistory,
  getApiConfig,
  scanThreat,
  submitCommunityReport,
} from '../services/api';
import { getLocalDemoDashboardSnapshot, runLocalDemoFallback } from '../services/offlineFallback';
import type { ContentTypeInput, ScanResult } from '../types/fraud';

interface ScannerPageProps {
  initialContent?: string;
  initialType?: ContentTypeInput;
  engineMode: 'checking' | 'live_api' | 'local_demo';
  onModeChange: (mode: 'live_api' | 'local_demo') => void;
}

const TEST_PRESETS: Array<{ label: string; type: ContentTypeInput; content: string }> = [
  {
    label: 'AWS Sign-In (Safe)',
    type: 'url',
    content: 'https://signin.aws.amazon.com/console',
  },
  {
    label: 'Normal Message (Safe)',
    type: 'message',
    content:
      'Hi team, our weekly design sync is moved to 3 PM tomorrow in Room 4B. Let me know if you need the slide deck.',
  },
  {
    label: 'OTP Scam SMS',
    type: 'message',
    content:
      'URGENT: Your bank account will be blocked in 2 hours. Share the 6-digit OTP sent to your phone immediately with our support agent or click http://192.168.1.45/verify to avoid suspension.',
  },
  {
    label: 'Fake Bank Suspension',
    type: 'message',
    content:
      'Dear Customer, your HDFC Bank netbanking has been suspended due to incomplete KYC. Update your PAN and debit card PIN immediately at http://hdfc-kyc-update.top/login within 24 hrs.',
  },
  {
    label: 'Fake Internship Fee',
    type: 'message',
    content:
      'Congratulations! You are selected for a remote Google Software Intern role with Rs 45,000 stipend. Pay a refundable registration fee of Rs 1,999 via UPI before 6 PM to confirm your offer letter.',
  },
  {
    label: 'IP-Based URL',
    type: 'url',
    content: 'http://185.220.101.44/auth/login.php',
  },
  {
    label: 'Excessive Subdomains',
    type: 'url',
    content: 'https://secure.login.verify.account.update-billing.example-portal.ru/auth',
  },
  {
    label: 'URL Shortener',
    type: 'url',
    content: 'https://bit.ly/3xClaimPrizeNow',
  },
];

export function ScannerPage({
  initialContent = '',
  initialType = 'auto',
  engineMode,
  onModeChange,
}: ScannerPageProps) {
  const [content, setContent] = useState(initialContent);
  const [analyzedText, setAnalyzedText] = useState('');
  const [contentType, setContentType] = useState<ContentTypeInput>(initialType);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [isConnectionError, setIsConnectionError] = useState(false);

  const [history, setHistory] = useState<ScanResult[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);

  const [reportOpen, setReportOpen] = useState(false);
  const [reportCategory, setReportCategory] = useState('Phishing / Spoofed Link');
  const [reportDescription, setReportDescription] = useState('');
  const [reportRegion, setReportRegion] = useState('Local Analyst Submission');
  const [reportStatus, setReportStatus] = useState<'idle' | 'submitting' | 'saved' | 'error'>('idle');
  const [reportErrorMsg, setReportErrorMsg] = useState('');

  const apiConfig = getApiConfig();

  const loadHistory = useCallback(async () => {
    if (engineMode === 'local_demo') {
      setHistory(getLocalDemoDashboardSnapshot().history);
      setHistoryLoading(false);
      return;
    }
    setHistoryLoading(true);
    try {
      const res = await fetchScanHistory(8);
      setHistory(res.items || []);
    } catch {
      setHistory(getLocalDemoDashboardSnapshot().history);
    } finally {
      setHistoryLoading(false);
    }
  }, [engineMode]);

  useEffect(() => {
    if (engineMode !== 'checking') {
      loadHistory();
    }
  }, [engineMode, loadHistory]);

  useEffect(() => {
    if (initialContent) {
      setContent(initialContent);
      setContentType(initialType);
    }
  }, [initialContent, initialType]);

  const executeScan = async (overrideContent?: string, overrideType?: ContentTypeInput) => {
    const targetText = (overrideContent ?? content).trim();
    const targetType = overrideType ?? contentType;
    if (!targetText) {
      setApiError('Enter a suspicious URL, SMS, email, or payment request before analysing.');
      setIsConnectionError(false);
      return;
    }

    setApiError(null);
    setIsConnectionError(false);
    setIsScanning(true);
    setScanProgress(18);

    // If health check already confirmed local_demo mode, execute silent local demo engine cleanly
    if (engineMode === 'local_demo') {
      const demoResult = runLocalDemoFallback(targetText, targetType);
      setAnalyzedText(targetText);
      setResult(demoResult);
      setHistory((prev) => [demoResult, ...prev.slice(0, 7)]);
      setIsScanning(false);
      setScanProgress(0);
      return;
    }

    const progressTimer = window.setInterval(() => {
      setScanProgress((prev) => (prev < 86 ? prev + 14 : prev));
    }, 90);

    try {
      const data = await scanThreat(targetText, targetType);
      setScanProgress(100);
      setAnalyzedText(targetText);
      setResult(data);
      onModeChange('live_api');
      loadHistory();
    } catch (err) {
      if (err instanceof ApiConnectionError) {
        setIsConnectionError(true);
        setApiError(err.message);
        onModeChange('local_demo');
      } else {
        setIsConnectionError(false);
        setApiError((err as Error).message || 'Unable to complete analysis.');
      }
    } finally {
      window.clearInterval(progressTimer);
      setTimeout(() => {
        setIsScanning(false);
        setScanProgress(0);
      }, 180);
    }
  };

  const handleRunOfflineDemo = () => {
    const targetText = content.trim();
    if (!targetText) {
      setApiError('Enter a URL or message first to run Local Demo analysis.');
      setIsConnectionError(false);
      return;
    }
    try {
      const demoResult = runLocalDemoFallback(targetText, contentType);
      setAnalyzedText(targetText);
      setResult(demoResult);
      setApiError(null);
      setIsConnectionError(false);
    } catch (err) {
      setApiError((err as Error).message);
    }
  };

  const handleSubmitCommunityReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!result) return;
    setReportStatus('submitting');
    setReportErrorMsg('');
    try {
      await submitCommunityReport({
        category: reportCategory,
        content_type: result.content_type,
        target_preview: result.input_preview,
        description: reportDescription.trim() || result.summary,
        reporter_region: reportRegion,
      });
      setReportStatus('saved');
      setTimeout(() => {
        setReportOpen(false);
        setReportStatus('idle');
        setReportDescription('');
      }, 1200);
    } catch (err) {
      setReportStatus('error');
      setReportErrorMsg((err as Error).message || 'Could not save report.');
    }
  };

  const kiraState = riskToKiraState(result?.risk_level, isScanning);
  const kiraGuidance = isScanning
    ? 'Inspecting domain syntax, lexical anomalies, credential requests, and coercive urgency patterns...'
    : result
      ? result.risk_level === 'HIGH'
        ? 'Strong deception markers detected. Do not open links, share OTPs, or send payment.'
        : result.risk_level === 'MEDIUM'
          ? 'Mixed or obscured signals found. Verify through an official website or app before proceeding.'
          : 'No high-risk static markers triggered. Always confirm unfamiliar requests through a second channel.'
      : 'Paste any link, SMS, email, or payment request. I inspect URLs statically without opening them.';

  const xrayUrl =
    result?.content_type === 'url'
      ? analyzedText || result.input_preview
      : result?.extracted_urls && result.extracted_urls.length > 0
        ? result.extracted_urls[0]
        : null;

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-[#252B35] pb-6 md:flex-row md:items-end">
        <div>
          <p className="font-mono text-xs tracking-wider text-[#83D6C5]">Investigation Workspace</p>
          <h1 className="mt-1.5 font-display text-3xl font-bold tracking-tight text-[#E9E4D9]">
            Threat Scanner
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-[#9299A5]">
            Analyse suspicious URLs, messages, and payment requests with URL Anatomy X-Ray, highlighted manipulation triggers, and a shareable Verdict Card.
          </p>
        </div>

        <div className="text-left md:text-right font-mono text-xs text-[#9299A5]">
          <span>Engine: </span>
          <span className="text-[#E9E4D9]">
            {engineMode === 'local_demo'
              ? 'LOCAL DEMO (Browser Rule Engine)'
              : apiConfig.mode === 'same_origin_proxy'
                ? 'Python Engine (/api)'
                : apiConfig.baseUrl}
          </span>
        </div>
      </div>

      <div className="mt-8 grid gap-6 lg:grid-cols-12">
        {/* Main Investigation Panel */}
        <div className="space-y-6 lg:col-span-8">
          <div className="relative overflow-hidden rounded-xl border border-[#252B35] bg-[#171B22] p-6">
            {isScanning && (
              <motion.div
                aria-hidden="true"
                initial={{ top: 0, opacity: 0.9 }}
                animate={{ top: ['0%', '100%', '0%'] }}
                transition={{ duration: 1.6, repeat: Infinity, ease: 'easeInOut' }}
                className="pointer-events-none absolute inset-x-0 z-10 h-[2px] bg-gradient-to-r from-transparent via-[#83D6C5] to-transparent"
              />
            )}

            {/* Content-Type Segmented Control */}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div
                role="group"
                aria-label="Content type selector"
                className="inline-flex items-center gap-1 rounded-lg border border-[#252B35] bg-[#101319] p-1"
              >
                {(
                  [
                    { id: 'auto', label: 'Auto Detect' },
                    { id: 'url', label: 'URL / Link' },
                    { id: 'message', label: 'Message / SMS' },
                  ] as const
                ).map((opt) => {
                  const active = contentType === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setContentType(opt.id)}
                      className={`rounded-md px-3.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                        active
                          ? 'bg-[#252B35] text-[#E9E4D9]'
                          : 'text-[#9299A5] hover:text-[#E9E4D9]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-3 text-xs text-[#9299A5]">
                <span className="font-mono tabular-nums">{content.length} / 10,000 chars</span>
                {content && (
                  <button
                    type="button"
                    onClick={() => {
                      setContent('');
                      setApiError(null);
                    }}
                    className="inline-flex items-center gap-1 text-[#9299A5] hover:text-[#FF704D] transition-colors cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>Clear</span>
                  </button>
                )}
              </div>
            </div>

            <label htmlFor="threat-input" className="sr-only">
              Paste suspicious URL or message
            </label>
            <textarea
              id="threat-input"
              rows={5}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste a suspicious link (e.g. http://hdfc-kyc-update.top/login) or message (e.g. OTP, KYC suspension, or internship fee request)..."
              className="mt-4 w-full resize-y rounded-lg border border-[#252B35] bg-[#101319] p-4 font-mono text-sm leading-relaxed text-[#E9E4D9] placeholder:text-[#9299A5]/60 focus:border-[#83D6C5] focus:outline-none"
            />

            <div className="mt-4">
              <p className="font-mono text-[11px] text-[#9299A5]">Sample Cases (Click to load)</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {TEST_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => {
                      setContent(preset.content);
                      setContentType(preset.type);
                      setApiError(null);
                    }}
                    className="rounded-md border border-[#252B35] bg-[#101319] px-2.5 py-1 text-xs text-[#9299A5] hover:border-[#83D6C5]/50 hover:text-[#E9E4D9] transition-colors cursor-pointer"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-[#252B35] pt-5">
              <p className="text-xs text-[#9299A5]">
                Static lexical inspection · URLs are never visited
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handleRunOfflineDemo}
                  disabled={isScanning}
                  className="rounded-md border border-[#252B35] bg-[#101319] px-4 py-2.5 text-xs font-medium text-[#9299A5] hover:border-[#9299A5] hover:text-[#E9E4D9] transition-colors disabled:opacity-50 cursor-pointer"
                >
                  Run Offline Demo Fallback
                </button>
                <button
                  type="button"
                  onClick={() => executeScan()}
                  disabled={isScanning}
                  className="inline-flex items-center gap-2 rounded-md bg-[#FF704D] px-5 py-2.5 text-xs font-semibold tracking-wide text-[#101319] hover:bg-[#ff8566] transition-colors disabled:opacity-60 cursor-pointer"
                >
                  {isScanning ? (
                    <>
                      <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                      <span>Analysing Threat...</span>
                    </>
                  ) : (
                    <span>Analyze Threat</span>
                  )}
                </button>
              </div>
            </div>

            {isScanning && (
              <div className="mt-4 h-1 w-full overflow-hidden rounded-full bg-[#101319]">
                <motion.div
                  className="h-full bg-[#83D6C5]"
                  initial={{ width: '0%' }}
                  animate={{ width: `${scanProgress}%` }}
                  transition={{ duration: 0.15 }}
                />
              </div>
            )}
          </div>

          <AnimatePresence>
            {apiError && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                role="alert"
                className="rounded-xl border border-[#FF704D]/50 bg-[#171B22] p-5"
              >
                <div className="flex items-start gap-3">
                  <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#FF704D]" />
                  <div className="flex-1">
                    <h2 className="font-display text-sm font-semibold text-[#E9E4D9]">
                      {isConnectionError ? 'Backend API Unreachable' : 'Input Validation Notice'}
                    </h2>
                    <p className="mt-1 text-sm text-[#9299A5]">{apiError}</p>

                    {isConnectionError && (
                      <div className="mt-4 flex flex-wrap gap-3">
                        <button
                          type="button"
                          onClick={() => {
                            onModeChange('live_api');
                            executeScan();
                          }}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#252B35] bg-[#101319] px-3.5 py-2 text-xs font-medium text-[#E9E4D9] hover:border-[#83D6C5] transition-colors cursor-pointer"
                        >
                          <RefreshCw className="h-3.5 w-3.5" />
                          <span>Retry API</span>
                        </button>
                        <button
                          type="button"
                          onClick={handleRunOfflineDemo}
                          className="inline-flex items-center gap-1.5 rounded-md bg-[#E9E4D9] px-3.5 py-2 text-xs font-semibold text-[#101319] hover:bg-white transition-colors cursor-pointer"
                        >
                          <Sparkles className="h-3.5 w-3.5" />
                          <span>Run Offline Demo Fallback</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Analysis Results Workspace */}
          <AnimatePresence mode="wait">
            {result && (
              <motion.div
                key={result.scan_id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
                className="space-y-6"
              >
                {/* Score + Verdict Overview */}
                <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#252B35] pb-4 text-xs text-[#9299A5]">
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <span className="text-[#E9E4D9]">{result.scan_id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{result.content_type.toUpperCase()}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {result.analysis_mode === 'local_demo_fallback'
                          ? 'LOCAL DEMO (Browser Engine)'
                          : 'Python Heuristic Engine'}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {result.storage_backend === 'aws_dynamodb'
                          ? 'AWS DynamoDB'
                          : result.storage_backend === 'local_sqlite'
                            ? 'Local SQLite'
                            : 'Browser Memory (Not Saved to AWS)'}
                      </span>
                    </div>

                    {result.analysis_mode !== 'local_demo_fallback' && (
                      <button
                        type="button"
                        onClick={() => {
                          setReportOpen(true);
                          setReportStatus('idle');
                        }}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[#252B35] bg-[#101319] px-3 py-1.5 text-xs font-medium text-[#FF704D] hover:border-[#FF704D] transition-colors cursor-pointer"
                      >
                        <Flag className="h-3.5 w-3.5" />
                        <span>Report Threat</span>
                      </button>
                    )}
                  </div>

                  {result.analysis_mode === 'local_demo_fallback' && (
                    <div className="mt-4 rounded-lg border border-[#F5B749]/40 bg-[#101319] px-4 py-2.5 text-xs text-[#F5B749]">
                      LOCAL DEMO — Generated locally by the client-side rule engine. AWS was not contacted and this scan was not written to DynamoDB.
                    </div>
                  )}

                  <div className="mt-6 grid items-center gap-6 sm:grid-cols-12">
                    <div className="flex justify-center sm:col-span-4">
                      <RiskMeter score={result.risk_score} riskLevel={result.risk_level} />
                    </div>

                    <div className="sm:col-span-8">
                      <p className="font-mono text-xs text-[#9299A5]">Assessment Summary</p>
                      <h2 className="mt-1.5 font-display text-xl font-bold text-[#E9E4D9]">
                        {result.summary}
                      </h2>

                      <div className="mt-4 rounded-lg border border-[#252B35] bg-[#101319] p-3.5">
                        <p className="font-mono text-[11px] text-[#9299A5]">Analysed Input</p>
                        <p className="mt-1 break-all font-mono text-xs text-[#E9E4D9]">
                          {result.input_preview}
                        </p>
                      </div>

                      {result.url_metadata && (
                        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-[#9299A5]">
                          <span>
                            Host: <strong className="font-mono text-[#E9E4D9]">{result.url_metadata.hostname || 'unknown'}</strong>
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{result.url_metadata.https_note}</span>
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                {/* Feature A: URL Anatomy & Deception X-Ray */}
                {xrayUrl && (
                  <UrlAnatomyXRay url={xrayUrl} indicators={result.indicators} />
                )}

                {/* Feature B: Highlighted Evidence & Manipulation Triggers */}
                {result.content_type === 'message' && (
                  <MessageTriggerHighlighter text={analyzedText || result.input_preview} />
                )}

                {/* Detected Indicators */}
                <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                  <div className="flex items-center justify-between gap-4">
                    <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
                      Detected Indicators ({result.indicators.length})
                    </h3>
                    <span className="font-mono text-xs text-[#9299A5] tabular-nums">
                      Weighted Total: {result.risk_score}/100
                    </span>
                  </div>

                  {result.indicators.length === 0 ? (
                    <div className="mt-4 flex items-start gap-3 rounded-lg border border-[#83D6C5]/30 bg-[#101319] p-4">
                      <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-[#83D6C5]" />
                      <div>
                        <p className="text-sm font-medium text-[#E9E4D9]">
                          No suspicious indicators detected
                        </p>
                        <p className="mt-1 text-xs leading-relaxed text-[#9299A5]">
                          Static lexical checks found no brand spoofing, raw IP hosts, advance-fee patterns, or OTP harvesting language.
                        </p>
                      </div>
                    </div>
                  ) : (
                    <div className="mt-4 space-y-3">
                      {result.indicators.map((ind, idx) => {
                        const sevColor =
                          ind.severity === 'high'
                            ? 'text-[#FF704D]'
                            : ind.severity === 'medium'
                              ? 'text-[#F5B749]'
                              : 'text-[#83D6C5]';
                        return (
                          <motion.div
                            key={ind.id}
                            initial={{ opacity: 0, y: 8 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ delay: idx * 0.05, duration: 0.22 }}
                            className="rounded-lg border border-[#252B35] bg-[#101319] p-4"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <ShieldAlert className={`h-4 w-4 shrink-0 ${sevColor}`} />
                                <h4 className="text-sm font-semibold text-[#E9E4D9]">{ind.title}</h4>
                              </div>
                              <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
                                <span className={sevColor}>{ind.severity.toUpperCase()}</span>
                                <span aria-hidden="true" className="text-[#9299A5]">·</span>
                                <span className="text-[#E9E4D9]">+{ind.weight} pts</span>
                              </div>
                            </div>
                            <p className="mt-2 text-xs leading-relaxed text-[#9299A5]">
                              {ind.explanation}
                            </p>
                            <p className="mt-2 font-mono text-[11px] text-[#E9E4D9]/80">
                              Evidence: {ind.evidence}
                            </p>
                          </motion.div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Feature C: Shareable Threat Verdict Card & Safe-Reply Protocol */}
                <ThreatVerdictCard result={result} />

                {/* Recommended Actions */}
                <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                  <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
                    Recommended Safety Actions
                  </h3>
                  <ul className="mt-4 space-y-2.5">
                    {result.recommendations.map((rec, i) => (
                      <li key={i} className="flex items-start gap-3 text-sm leading-relaxed text-[#E9E4D9]/90">
                        <span className="font-mono text-xs text-[#83D6C5] mt-1 tabular-nums">
                          0{i + 1}.
                        </span>
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-5 border-t border-[#252B35] pt-4 text-xs text-[#9299A5]">
                    {result.limitations_note}
                  </p>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Right Sidebar: KIRA Assistant & Recent Scan History */}
        <div className="space-y-6 lg:col-span-4">
          <KiraAssistantCard state={kiraState} guidance={kiraGuidance} />

          <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-display text-sm font-semibold text-[#E9E4D9]">
                Recent Scan History
              </h3>
              <button
                type="button"
                onClick={loadHistory}
                className="font-mono text-xs text-[#83D6C5] hover:text-[#E9E4D9] transition-colors cursor-pointer"
              >
                Refresh
              </button>
            </div>

            {historyLoading ? (
              <div className="mt-4 space-y-2.5">
                {[1, 2, 3].map((n) => (
                  <div key={n} className="h-14 animate-pulse rounded-lg bg-[#101319]" />
                ))}
              </div>
            ) : history.length === 0 ? (
              <p className="mt-4 text-xs text-[#9299A5]">
                No scans recorded yet. Submit a link or message to persist your first investigation.
              </p>
            ) : (
              <div className="mt-4 space-y-2.5">
                {history.slice(0, 6).map((item) => {
                  const tone =
                    item.risk_level === 'HIGH'
                      ? 'text-[#FF704D]'
                      : item.risk_level === 'MEDIUM'
                        ? 'text-[#F5B749]'
                        : 'text-[#83D6C5]';
                  return (
                    <button
                      key={item.scan_id}
                      type="button"
                      onClick={() => {
                        setResult(item);
                        setAnalyzedText(item.input_preview);
                        setContent(item.input_preview);
                        setContentType(item.content_type);
                        setApiError(null);
                      }}
                      className="w-full rounded-lg border border-[#252B35] bg-[#101319] p-3 text-left transition-colors hover:border-[#9299A5] cursor-pointer"
                    >
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className={tone}>
                          {item.risk_level} · {item.risk_score}/100
                        </span>
                        <span className="text-[#9299A5]">
                          {item.is_demo ? 'Demo' : 'Live'}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-[#E9E4D9]">
                        {item.input_preview}
                      </p>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Report to Community Modal */}
      <AnimatePresence>
        {reportOpen && result && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 10 }}
              className="w-full max-w-md rounded-xl border border-[#252B35] bg-[#171B22] p-6"
            >
              <h3 className="font-display text-lg font-bold text-[#E9E4D9]">
                Submit Community Threat Report
              </h3>
              <p className="mt-1 text-xs text-[#9299A5]">
                Saves this threat pattern to the intelligence feed so others can recognize it.
              </p>

              <form onSubmit={handleSubmitCommunityReport} className="mt-5 space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Category</label>
                  <select
                    value={reportCategory}
                    onChange={(e) => setReportCategory(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                  >
                    <option>Phishing / Spoofed Link</option>
                    <option>OTP / Banking Scam</option>
                    <option>Fake Internship / Job Fee</option>
                    <option>UPI / Payment Request Scam</option>
                    <option>Other Social Engineering</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Region / Context</label>
                  <input
                    type="text"
                    value={reportRegion}
                    onChange={(e) => setReportRegion(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                    required
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Context Notes</label>
                  <textarea
                    rows={3}
                    value={reportDescription}
                    onChange={(e) => setReportDescription(e.target.value)}
                    placeholder="Where was this received (SMS, WhatsApp, email) and what did the sender claim?"
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] p-3 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                    required
                  />
                </div>

                {reportStatus === 'error' && (
                  <p className="text-xs text-[#FF704D]">{reportErrorMsg}</p>
                )}
                {reportStatus === 'saved' && (
                  <p className="text-xs text-[#83D6C5]">Report saved to community feed.</p>
                )}

                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setReportOpen(false)}
                    className="rounded-md border border-[#252B35] px-4 py-2 text-xs font-medium text-[#9299A5] hover:text-[#E9E4D9] cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={reportStatus === 'submitting'}
                    className="rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] disabled:opacity-60 cursor-pointer"
                  >
                    {reportStatus === 'submitting' ? 'Submitting...' : 'Save Report'}
                  </button>
                </div>
              </form>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
