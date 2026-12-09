import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, Flag, RefreshCw, ShieldAlert } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import type { AppPage } from '../components/Navbar';
import {
  fetchCommunityReports,
  fetchDashboardStats,
  fetchScanHistory,
  submitCommunityReport,
} from '../services/api';
import { getLocalDemoDashboardSnapshot } from '../services/offlineFallback';
import type { CommunityReport, ContentTypeInput, DashboardStats, ScanResult } from '../types/fraud';

interface DashboardPageProps {
  engineMode: 'checking' | 'live_api' | 'local_demo';
  onModeChange: (mode: 'live_api' | 'local_demo') => void;
  onNavigate: (page: AppPage) => void;
  onOpenInScanner: (content: string, contentType: ContentTypeInput) => void;
}

type HistoryFilter = 'ALL' | 'LIVE' | 'HIGH' | 'MEDIUM' | 'LOW';

export function DashboardPage({
  engineMode,
  onModeChange,
  onNavigate,
  onOpenInScanner,
}: DashboardPageProps) {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [reports, setReports] = useState<CommunityReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [isLocalDemoView, setIsLocalDemoView] = useState(false);

  const [filter, setFilter] = useState<HistoryFilter>('ALL');
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);

  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [reportCategory, setReportCategory] = useState('Fake KYC Suspension');
  const [reportTarget, setReportTarget] = useState('');
  const [reportDesc, setReportDesc] = useState('');
  const [reportRegion, setReportRegion] = useState('Community Analyst');
  const [submittingReport, setSubmittingReport] = useState(false);
  const [reportErr, setReportErr] = useState('');

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    if (engineMode === 'local_demo') {
      const demo = getLocalDemoDashboardSnapshot();
      setStats(demo.stats);
      setHistory(demo.history);
      setReports(demo.reports);
      setIsLocalDemoView(true);
      setLoading(false);
      return;
    }

    try {
      const [statsRes, historyRes, reportsRes] = await Promise.all([
        fetchDashboardStats(),
        fetchScanHistory(40),
        fetchCommunityReports(25),
      ]);
      setStats(statsRes);
      setHistory(historyRes.items || []);
      setReports(reportsRes.items || []);
      setIsLocalDemoView(false);
    } catch {
      // Fail silently into LOCAL DEMO view without throwing console errors or blocking banners
      const demo = getLocalDemoDashboardSnapshot();
      setStats(demo.stats);
      setHistory(demo.history);
      setReports(demo.reports);
      setIsLocalDemoView(true);
      onModeChange('local_demo');
    } finally {
      setLoading(false);
    }
  }, [engineMode, onModeChange]);

  useEffect(() => {
    if (engineMode !== 'checking') {
      loadDashboard();
    }
  }, [engineMode, loadDashboard]);

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      if (filter === 'LIVE') return !item.is_demo;
      if (filter === 'HIGH' || filter === 'MEDIUM' || filter === 'LOW') return item.risk_level === filter;
      return true;
    });
  }, [history, filter]);

  const highRiskAlerts = useMemo(
    () => history.filter((item) => item.risk_level === 'HIGH').slice(0, 5),
    [history]
  );

  const handleSubmitReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmittingReport(true);
    setReportErr('');
    try {
      await submitCommunityReport({
        category: reportCategory,
        content_type: 'auto',
        target_preview: reportTarget,
        description: reportDesc,
        reporter_region: reportRegion,
      });
      setReportModalOpen(false);
      setReportTarget('');
      setReportDesc('');
      loadDashboard();
    } catch (err) {
      setReportErr((err as Error).message || 'Failed to submit report.');
    } finally {
      setSubmittingReport(false);
    }
  };

  const totalScans = stats?.total_scans || 0;
  const highPct = totalScans ? Math.round(((stats?.high_risk_count || 0) / totalScans) * 100) : 0;
  const medPct = totalScans ? Math.round(((stats?.medium_risk_count || 0) / totalScans) * 100) : 0;
  const lowPct = totalScans ? Math.max(0, 100 - highPct - medPct) : 0;

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      {/* Page Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-[#252B35] pb-6 md:flex-row md:items-end">
        <div>
          <p className="font-mono text-xs tracking-wider text-[#83D6C5]">Intelligence Overview</p>
          <h1 className="mt-1.5 font-display text-3xl font-bold tracking-tight text-[#E9E4D9]">
            Threat Dashboard
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-[#9299A5]">
            Aggregated scan verdicts, high-risk detections, and community intelligence records. Demonstration baseline samples are explicitly labeled.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {isLocalDemoView && (
            <span className="font-mono text-xs text-[#F5B749]">
              LOCAL DEMO VIEW (Backend Offline)
            </span>
          )}

          <button
            type="button"
            onClick={() => {
              onModeChange('live_api');
              loadDashboard();
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#252B35] bg-[#171B22] px-3.5 py-2 text-xs font-medium text-[#E9E4D9] hover:border-[#83D6C5] transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Data</span>
          </button>

          {!isLocalDemoView && (
            <button
              type="button"
              onClick={() => setReportModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] transition-colors cursor-pointer"
            >
              <Flag className="h-3.5 w-3.5" />
              <span>Report Threat</span>
            </button>
          )}
        </div>
      </div>

      {/* Top Editorial Statistics Row — clean 24px gap and generous vertical padding */}
      <div className="mt-8 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25 }}
          className="flex min-h-[144px] flex-col justify-between rounded-xl border border-[#252B35] bg-[#171B22] p-6"
        >
          <p className="font-mono text-xs text-[#9299A5]">Total Investigations</p>
          <div className="mt-3 flex flex-wrap items-baseline justify-between gap-2">
            <span className="font-display text-4xl font-bold leading-none text-[#E9E4D9] tabular-nums">
              {loading ? '—' : stats?.total_scans ?? 0}
            </span>
            <span className="font-mono text-xs text-[#83D6C5] tabular-nums">
              {stats?.live_scan_count ?? 0} live · {stats?.demo_scan_count ?? 0} demo
            </span>
          </div>
          <p className="mt-3 text-xs leading-normal text-[#9299A5]">
            Storage: {stats?.storage_backend === 'aws_dynamodb' ? 'AWS DynamoDB' : stats?.storage_backend === 'browser_local_demo' ? 'Local Demo Memory' : 'Local SQLite'}
          </p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25, delay: 0.05 }}
          className="flex min-h-[144px] flex-col justify-between rounded-xl border border-[#252B35] bg-[#171B22] p-6"
        >
          <p className="font-mono text-xs text-[#9299A5]">High-Risk Alerts</p>
          <div className="mt-3 flex flex-wrap items-baseline justify-between gap-2">
            <span className="font-display text-4xl font-bold leading-none text-[#FF704D] tabular-nums">
              {loading ? '—' : stats?.high_risk_count ?? 0}
            </span>
            <span className="font-mono text-xs text-[#9299A5] tabular-nums">{highPct}% share</span>
          </div>
          <p className="mt-3 text-xs leading-normal text-[#9299A5]">Score 60–100 detections</p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25, delay: 0.1 }}
          className="flex min-h-[144px] flex-col justify-between rounded-xl border border-[#252B35] bg-[#171B22] p-6"
        >
          <p className="font-mono text-xs text-[#9299A5]">Mean Risk Score</p>
          <div className="mt-3 flex items-baseline gap-1.5">
            <span className="font-display text-4xl font-bold leading-none text-[#E9E4D9] tabular-nums">
              {loading ? '—' : stats?.average_risk_score ?? 0}
            </span>
            <span className="font-mono text-xs text-[#9299A5]">/ 100</span>
          </div>
          <p className="mt-3 text-xs leading-normal text-[#9299A5]">Across stored scans</p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25, delay: 0.15 }}
          className="flex min-h-[144px] flex-col justify-between rounded-xl border border-[#252B35] bg-[#171B22] p-6"
        >
          <p className="font-mono text-xs text-[#9299A5]">Community Reports</p>
          <div className="mt-3 flex flex-wrap items-baseline justify-between gap-2">
            <span className="font-display text-4xl font-bold leading-none text-[#83D6C5] tabular-nums">
              {loading ? '—' : stats?.total_reports ?? 0}
            </span>
            <span className="font-mono text-xs text-[#9299A5] tabular-nums">
              {stats?.live_report_count ?? 0} live
            </span>
          </div>
          <p className="mt-3 text-xs leading-normal text-[#9299A5]">Submitted threat intelligence</p>
        </motion.div>
      </div>

      {/* Asymmetrical Middle Section: Threat Distribution Chart + High-Risk Alerts */}
      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-semibold text-[#E9E4D9]">
                Threat Distribution
              </h2>
              <p className="mt-0.5 text-xs text-[#9299A5]">
                Proportion of HIGH, MEDIUM, and LOW verdicts across saved investigations
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="inline-flex items-center gap-1 font-mono text-xs text-[#83D6C5] hover:text-[#E9E4D9] transition-colors cursor-pointer"
            >
              <span>Run New Scan</span>
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-6">
            <div className="flex h-4 w-full overflow-hidden rounded-md bg-[#101319]">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${highPct}%` }}
                transition={{ duration: 0.55, ease: [0.16, 1, 0.3, 1] }}
                className="h-full bg-[#FF704D]"
              />
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${medPct}%` }}
                transition={{ duration: 0.55, delay: 0.08, ease: [0.16, 1, 0.3, 1] }}
                className="h-full bg-[#F5B749]"
              />
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${lowPct}%` }}
                transition={{ duration: 0.55, delay: 0.16, ease: [0.16, 1, 0.3, 1] }}
                className="h-full bg-[#83D6C5]"
              />
            </div>

            <div className="mt-5 grid gap-4 sm:grid-cols-3">
              <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-medium text-[#FF704D]">HIGH RISK</span>
                  <span className="font-mono text-[#E9E4D9] tabular-nums">{stats?.high_risk_count ?? 0}</span>
                </div>
                <p className="mt-1.5 font-mono text-lg font-semibold text-[#E9E4D9] tabular-nums">
                  {highPct}%
                </p>
              </div>

              <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-medium text-[#F5B749]">MEDIUM RISK</span>
                  <span className="font-mono text-[#E9E4D9] tabular-nums">{stats?.medium_risk_count ?? 0}</span>
                </div>
                <p className="mt-1.5 font-mono text-lg font-semibold text-[#E9E4D9] tabular-nums">
                  {medPct}%
                </p>
              </div>

              <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-medium text-[#83D6C5]">LOW RISK</span>
                  <span className="font-mono text-[#E9E4D9] tabular-nums">{stats?.low_risk_count ?? 0}</span>
                </div>
                <p className="mt-1.5 font-mono text-lg font-semibold text-[#E9E4D9] tabular-nums">
                  {lowPct}%
                </p>
              </div>
            </div>
          </div>

          <div className="mt-6 border-t border-[#252B35] pt-5">
            <div className="flex items-center justify-between text-xs text-[#9299A5]">
              <span>Inspected Channels</span>
              <span className="font-mono text-[#E9E4D9] tabular-nums">
                URL: {stats?.channel_split.url ?? 0} · Message: {stats?.channel_split.message ?? 0}
              </span>
            </div>
          </div>
        </div>

        {/* High-Risk Alerts Feed */}
        <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-semibold text-[#E9E4D9]">
              High-Risk Alerts
            </h2>
            <ShieldAlert className="h-4 w-4 text-[#FF704D]" />
          </div>

          {loading ? (
            <div className="mt-4 space-y-3">
              {[1, 2, 3].map((n) => (
                <div key={n} className="h-16 animate-pulse rounded-lg bg-[#101319]" />
              ))}
            </div>
          ) : highRiskAlerts.length === 0 ? (
            <p className="mt-4 text-xs text-[#9299A5]">No high-risk alerts recorded yet.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {highRiskAlerts.map((alert) => (
                <button
                  key={alert.scan_id}
                  type="button"
                  onClick={() => setSelectedScan(alert)}
                  className="w-full rounded-lg border border-[#252B35] bg-[#101319] p-3.5 text-left transition-colors hover:border-[#FF704D]/60 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-[#FF704D] tabular-nums">
                      HIGH · {alert.risk_score}/100
                    </span>
                    <span className="text-[#9299A5]">
                      {alert.is_demo ? 'Demo Sample' : 'Live Record'}
                    </span>
                  </div>
                  <p className="mt-1.5 truncate font-mono text-xs text-[#E9E4D9]">
                    {alert.input_preview}
                  </p>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Bottom Section: Recent Scan History & Community Reports */}
      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-lg font-semibold text-[#E9E4D9]">
              Recent Scan History
            </h2>

            <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[#252B35] bg-[#101319] p-1">
              {(['ALL', 'LIVE', 'HIGH', 'MEDIUM', 'LOW'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`rounded px-2.5 py-1 font-mono text-[11px] transition-colors cursor-pointer ${
                    filter === tab
                      ? 'bg-[#252B35] text-[#E9E4D9]'
                      : 'text-[#9299A5] hover:text-[#E9E4D9]'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="mt-4 space-y-2.5">
              {[1, 2, 3, 4].map((n) => (
                <div key={n} className="h-12 animate-pulse rounded-lg bg-[#101319]" />
              ))}
            </div>
          ) : filteredHistory.length === 0 ? (
            <div className="mt-6 rounded-lg border border-[#252B35] bg-[#101319] p-6 text-center">
              <p className="text-sm text-[#E9E4D9]">No scans match this filter.</p>
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="mt-3 rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] cursor-pointer"
              >
                Scan a Threat
              </button>
            </div>
          ) : (
            <div className="mt-4 divide-y divide-[#252B35] rounded-lg border border-[#252B35] bg-[#101319]">
              {filteredHistory.slice(0, 10).map((item) => {
                const color =
                  item.risk_level === 'HIGH'
                    ? 'text-[#FF704D]'
                    : item.risk_level === 'MEDIUM'
                      ? 'text-[#F5B749]'
                      : 'text-[#83D6C5]';
                return (
                  <button
                    key={item.scan_id}
                    type="button"
                    onClick={() => setSelectedScan(item)}
                    className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-[#171B22] cursor-pointer"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9299A5]">
                        <span className="text-[#E9E4D9]">{item.scan_id}</span>
                        <span aria-hidden="true">·</span>
                        <span>{item.content_type.toUpperCase()}</span>
                        <span aria-hidden="true">·</span>
                        <span>{item.is_demo ? 'Demo Baseline' : 'Live Scan'}</span>
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-[#E9E4D9]/90">
                        {item.input_preview}
                      </p>
                    </div>

                    <div className="shrink-0 text-right font-mono tabular-nums">
                      <p className={`text-xs font-semibold ${color}`}>{item.risk_level}</p>
                      <p className="text-[11px] text-[#9299A5]">{item.risk_score}/100</p>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-lg font-semibold text-[#E9E4D9]">
              Community Reports
            </h2>
            <span className="font-mono text-xs text-[#9299A5] tabular-nums">
              {reports.length} entries
            </span>
          </div>

          {loading ? (
            <div className="mt-4 space-y-3">
              {[1, 2, 3].map((n) => (
                <div key={n} className="h-20 animate-pulse rounded-lg bg-[#101319]" />
              ))}
            </div>
          ) : reports.length === 0 ? (
            <p className="mt-4 text-xs text-[#9299A5]">No community reports submitted yet.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {reports.slice(0, 6).map((rep) => (
                <div
                  key={rep.report_id}
                  className="rounded-lg border border-[#252B35] bg-[#101319] p-4"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-[#E9E4D9]">{rep.category}</span>
                    <span className="font-mono text-[11px] text-[#FF704D] tabular-nums">
                      {rep.risk_level} · {rep.risk_score}/100
                    </span>
                  </div>
                  <p className="mt-1.5 break-all font-mono text-[11px] text-[#83D6C5]">
                    {rep.target_preview}
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#9299A5]">
                    {rep.description}
                  </p>
                  <p className="mt-2 font-mono text-[11px] text-[#9299A5]">
                    {rep.reporter_region} · {rep.is_demo ? 'Demo Baseline' : 'Verified Submission'}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Investigation Detail Modal */}
      <AnimatePresence>
        {selectedScan && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setSelectedScan(null)}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 8 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-lg rounded-xl border border-[#252B35] bg-[#171B22] p-6"
            >
              <div className="flex items-center justify-between gap-3">
                <span className="font-mono text-xs text-[#9299A5]">
                  {selectedScan.scan_id} · {selectedScan.is_demo ? 'Demo Baseline' : 'Live Scan'}
                </span>
                <span
                  className={`font-mono text-xs font-semibold ${
                    selectedScan.risk_level === 'HIGH'
                      ? 'text-[#FF704D]'
                      : selectedScan.risk_level === 'MEDIUM'
                        ? 'text-[#F5B749]'
                        : 'text-[#83D6C5]'
                  }`}
                >
                  {selectedScan.risk_level} ({selectedScan.risk_score}/100)
                </span>
              </div>

              <h3 className="mt-3 font-display text-lg font-bold text-[#E9E4D9]">
                {selectedScan.summary}
              </h3>

              <div className="mt-4 rounded-lg border border-[#252B35] bg-[#101319] p-3.5 font-mono text-xs break-all text-[#E9E4D9]">
                {selectedScan.input_preview}
              </div>

              {selectedScan.indicators && selectedScan.indicators.length > 0 && (
                <div className="mt-4 space-y-2">
                  <p className="font-mono text-xs text-[#9299A5]">Detected Indicators</p>
                  {selectedScan.indicators.map((ind) => (
                    <div key={ind.id} className="rounded-md border border-[#252B35] bg-[#101319] p-3 text-xs">
                      <div className="flex justify-between font-medium text-[#E9E4D9]">
                        <span>{ind.title}</span>
                        <span className="font-mono text-[#FF704D]">+{ind.weight}</span>
                      </div>
                      <p className="mt-1 text-[#9299A5]">{ind.explanation}</p>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-6 flex justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setSelectedScan(null)}
                  className="rounded-md border border-[#252B35] px-4 py-2 text-xs font-medium text-[#9299A5] hover:text-[#E9E4D9] cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onOpenInScanner(selectedScan.input_preview, selectedScan.content_type);
                    setSelectedScan(null);
                  }}
                  className="rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] cursor-pointer"
                >
                  Re-Inspect in Scanner
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Submit Community Report Modal */}
      <AnimatePresence>
        {reportModalOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 8 }}
              className="w-full max-w-md rounded-xl border border-[#252B35] bg-[#171B22] p-6"
            >
              <h3 className="font-display text-lg font-bold text-[#E9E4D9]">
                Report Suspicious Link or Message
              </h3>
              <p className="mt-1 text-xs text-[#9299A5]">
                Submitted reports are evaluated by the Python detection engine and saved to local SQLite or AWS DynamoDB.
              </p>

              <form onSubmit={handleSubmitReport} className="mt-5 space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Scam Category</label>
                  <select
                    value={reportCategory}
                    onChange={(e) => setReportCategory(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                  >
                    <option>Fake KYC Suspension</option>
                    <option>OTP / Banking Fraud</option>
                    <option>Internship / Job Fee Scam</option>
                    <option>IP-Hosted Phishing Portal</option>
                    <option>Shortened Link Lure</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Suspicious URL or Excerpt</label>
                  <input
                    type="text"
                    value={reportTarget}
                    onChange={(e) => setReportTarget(e.target.value)}
                    placeholder="e.g. http://hdfc-kyc-update.top/login"
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 font-mono text-xs text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                    required
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Region / Channel</label>
                  <input
                    type="text"
                    value={reportRegion}
                    onChange={(e) => setReportRegion(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#E9E4D9]">Incident Description</label>
                  <textarea
                    rows={3}
                    value={reportDesc}
                    onChange={(e) => setReportDesc(e.target.value)}
                    placeholder="Describe how the scam was delivered and what the sender demanded."
                    className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] p-3 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                    required
                  />
                </div>

                {reportErr && <p className="text-xs text-[#FF704D]">{reportErr}</p>}

                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setReportModalOpen(false)}
                    className="rounded-md border border-[#252B35] px-4 py-2 text-xs font-medium text-[#9299A5] hover:text-[#E9E4D9] cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submittingReport}
                    className="rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] disabled:opacity-60 cursor-pointer"
                  >
                    {submittingReport ? 'Submitting...' : 'Save Report'}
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
