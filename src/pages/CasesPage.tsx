import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Coins,
  FileSpreadsheet,
  Lock,
  LogOut,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { FundTokenGraphSvg, formatMinorMoney } from '../components/FundTokenGraphSvg';
import {
  createFundToken,
  fetchAuthStatus,
  fetchComplaintDetail,
  fetchComplaints,
  fetchFundTokenDetail,
  fetchFundTokenEvents,
  importFundTokenTransactions,
  loginInvestigator,
  rebuildFundTokenGraph,
  setupInvestigator,
} from '../services/api';
import type {
  ComplaintCase,
  FundTokenRecord,
  FundTokenTraceGraph,
  InvestigatorUser,
  LedgerEventRecord,
  RecordedTransaction,
} from '../types/fraud';

const SAMPLE_10K_SPLIT_JSON = JSON.stringify(
  [
    {
      txn_ref: 'TXN-HOP-6000',
      from_alias: 'ACCT-VICTIM-8A2F',
      to_alias: 'ACCT-MULE-3C91',
      amount_minor: 600000,
      txn_timestamp: '2026-12-09T09:05:00Z',
      txn_type: 'TRANSFER',
    },
    {
      txn_ref: 'TXN-HOP-4000',
      from_alias: 'ACCT-VICTIM-8A2F',
      to_alias: 'ACCT-MULE-9F12',
      amount_minor: 400000,
      txn_timestamp: '2026-12-09T09:06:00Z',
      txn_type: 'TRANSFER',
    },
    {
      txn_ref: 'TXN-ATM-3000',
      from_alias: 'ACCT-MULE-3C91',
      to_alias: 'CASH-ATM-7D04',
      amount_minor: 300000,
      txn_timestamp: '2026-12-09T09:12:00Z',
      txn_type: 'CASH_OUT',
    },
  ],
  null,
  2
);

const SAMPLE_MIXED_CSV = [
  'txn_ref,from_alias,to_alias,amount_minor,txn_timestamp,txn_type',
  'TXN-HOP-6000,ACCT-VICTIM-8A2F,ACCT-MULE-3C91,600000,2026-12-09T09:05:00Z,TRANSFER',
  'TXN-CLEAN-6000,ACCT-OTHER-1102,ACCT-MULE-3C91,600000,2026-12-09T09:07:00Z,TRANSFER',
  'TXN-MIXED-OUT-4000,ACCT-MULE-3C91,ACCT-MULE-8840,400000,2026-12-09T09:15:00Z,TRANSFER',
].join('\n');

export function CasesPage() {
  // Auth state strictly held in React memory (never localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [user, setUser] = useState<InvestigatorUser | null>(null);
  const [authStatus, setAuthStatus] = useState<{ claimed: boolean; env_passcode_configured: boolean } | null>(null);
  const [authMode, setAuthMode] = useState<'setup' | 'login'>('setup');
  const [email, setEmail] = useState('investigator@fraudshield.local');
  const [displayName, setDisplayName] = useState('Lead Investigator');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');
  const [authLoading, setAuthLoading] = useState(false);

  // Complaint & Fund Token state
  const [complaints, setComplaints] = useState<ComplaintCase[]>([]);
  const [selectedComplaintId, setSelectedComplaintId] = useState<string>('');
  const [complaintDetail, setComplaintDetail] = useState<{
    complaint: ComplaintCase;
    source_transaction: RecordedTransaction | null;
    fund_token: FundTokenRecord | null;
  } | null>(null);
  const [traceGraph, setTraceGraph] = useState<FundTokenTraceGraph | null>(null);
  const [ledgerEvents, setLedgerEvents] = useState<LedgerEventRecord[]>([]);
  const [chainVerified, setChainVerified] = useState<boolean>(true);

  const [issuingStatus, setIssuingStatus] = useState<'idle' | 'pending' | 'issued' | 'error'>('idle');
  const [issuanceNotice, setIssuanceNotice] = useState('');
  const [caseError, setCaseError] = useState('');

  // Transaction import state
  const [importFormat, setImportFormat] = useState<'json' | 'csv'>('json');
  const [importText, setImportText] = useState(SAMPLE_10K_SPLIT_JSON);
  const [importing, setImporting] = useState(false);
  const [importSummary, setImportSummary] = useState('');

  useEffect(() => {
    let active = true;
    fetchAuthStatus()
      .then((res) => {
        if (!active) return;
        setAuthStatus(res);
        setAuthMode(res.claimed || res.env_passcode_configured ? 'login' : 'setup');
      })
      .catch(() => {
        if (active) setAuthError('Investigator backend unreachable. Start local server to manage Fund Tokens.');
      });
    return () => {
      active = false;
    };
  }, []);

  const loadTokenDetails = useCallback(
    async (tokenId: string, token: string) => {
      try {
        const [detailRes, eventsRes] = await Promise.all([
          fetchFundTokenDetail(tokenId, token),
          fetchFundTokenEvents(tokenId, token),
        ]);
        setTraceGraph(detailRes.trace);
        setLedgerEvents(eventsRes.events);
        setChainVerified(eventsRes.chain_verified);
      } catch (err) {
        setCaseError((err as Error).message);
      }
    },
    []
  );

  const loadComplaintsList = useCallback(
    async (token: string, preferredId?: string) => {
      try {
        const res = await fetchComplaints(token);
        setComplaints(res.items);
        const targetId = preferredId || res.items[0]?.complaint_id || '';
        if (targetId) {
          setSelectedComplaintId(targetId);
          const detail = await fetchComplaintDetail(targetId, token);
          setComplaintDetail(detail);
          if (detail.fund_token) {
            await loadTokenDetails(detail.fund_token.token_id, token);
          } else {
            setTraceGraph(null);
            setLedgerEvents([]);
          }
        }
      } catch (err) {
        setCaseError((err as Error).message);
      }
    },
    [loadTokenDetails]
  );

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setAuthLoading(true);
    try {
      const res =
        authMode === 'setup'
          ? await setupInvestigator({ email, display_name: displayName, password })
          : await loginInvestigator({ email, password });
      setAuthToken(res.token);
      setUser(res.user);
      setPassword('');
      await loadComplaintsList(res.token);
    } catch (err) {
      setAuthError((err as Error).message);
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSelectComplaint = async (complaintId: string) => {
    if (!authToken) return;
    setSelectedComplaintId(complaintId);
    setCaseError('');
    setIssuanceNotice('');
    setImportSummary('');
    try {
      const detail = await fetchComplaintDetail(complaintId, authToken);
      setComplaintDetail(detail);
      if (detail.fund_token) {
        await loadTokenDetails(detail.fund_token.token_id, authToken);
      } else {
        setTraceGraph(null);
        setLedgerEvents([]);
      }
    } catch (err) {
      setCaseError((err as Error).message);
    }
  };

  const handleCreateFundToken = async () => {
    if (!authToken || !complaintDetail) return;
    setIssuingStatus('pending');
    setIssuanceNotice('');
    setCaseError('');
    try {
      const res = await createFundToken(
        complaintDetail.complaint.complaint_id,
        {
          disputed_amount_minor: complaintDetail.complaint.disputed_amount_minor,
          idempotency_key: `${complaintDetail.complaint.complaint_id}:${complaintDetail.complaint.source_txn_ref}`,
        },
        authToken
      );
      setIssuingStatus('issued');
      setIssuanceNotice(
        res.recovered_from_ledger
          ? 'Reconciled and recovered existing Fund Token from committed ledger event.'
          : res.idempotent_replay
            ? 'Idempotent check: returned existing committed Fund Token.'
            : 'Permanent Fund Token issued and committed to permissioned ledger.'
      );
      await loadComplaintsList(authToken, complaintDetail.complaint.complaint_id);
    } catch (err) {
      setIssuingStatus('error');
      setCaseError((err as Error).message);
    }
  };

  const handleImportTransactions = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authToken || !complaintDetail?.fund_token) return;
    setImporting(true);
    setImportSummary('');
    setCaseError('');
    try {
      let res;
      if (importFormat === 'csv') {
        res = await importFundTokenTransactions(
          complaintDetail.fund_token.token_id,
          { format: 'csv', csv_text: importText },
          authToken
        );
      } else {
        const parsed = JSON.parse(importText);
        if (!Array.isArray(parsed)) throw new Error('JSON import must be an array of transactions.');
        res = await importFundTokenTransactions(
          complaintDetail.fund_token.token_id,
          { format: 'json', transactions: parsed },
          authToken
        );
      }
      setTraceGraph(res.graph);
      setImportSummary(
        `Imported ${res.inserted_count} new transaction(s) · ${res.duplicates_skipped} duplicate(s) skipped.`
      );
      await loadTokenDetails(complaintDetail.fund_token.token_id, authToken);
    } catch (err) {
      setCaseError((err as Error).message);
    } finally {
      setImporting(false);
    }
  };

  const handleRebuildFromLedger = async () => {
    if (!authToken || !complaintDetail?.fund_token) return;
    setCaseError('');
    try {
      const res = await rebuildFundTokenGraph(complaintDetail.fund_token.token_id, authToken);
      setTraceGraph(res.graph);
      setImportSummary('Projection views rebuilt from committed ledger events.');
    } catch (err) {
      setCaseError((err as Error).message);
    }
  };

  if (!authToken || !user) {
    return (
      <div className="mx-auto max-w-7xl px-6 py-12">
        <div className="mx-auto max-w-md rounded-xl border border-[#252B35] bg-[#171B22] p-6 sm:p-8">
          <div className="flex items-center gap-2.5 text-[#83D6C5]">
            <Lock className="h-5 w-5" />
            <span className="font-mono text-xs uppercase tracking-wider">
              Investigator Case Authorization
            </span>
          </div>

          <h1 className="mt-3 font-display text-2xl font-bold text-[#E9E4D9]">
            {authMode === 'setup' ? 'Claim Lead Investigator Access' : 'Investigator Sign In'}
          </h1>
          <p className="mt-1.5 text-xs leading-relaxed text-[#9299A5]">
            {authMode === 'setup'
              ? 'Create your local Lead Investigator credential to access restricted complaint records and issue Permanent Fund Tokens.'
              : 'Authenticate with your investigator credentials to inspect assigned complaints and trace Fund Tokens.'}
          </p>

          <form onSubmit={handleAuthSubmit} className="mt-6 space-y-4">
            {authMode === 'setup' && (
              <div>
                <label className="block text-xs font-medium text-[#E9E4D9]">Display Name</label>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                  required
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-[#E9E4D9]">Investigator Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#E9E4D9]">
                {authStatus?.env_passcode_configured ? 'Passcode / Password' : 'Password (min 6 chars)'}
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={6}
                className="mt-1.5 w-full rounded-md border border-[#252B35] bg-[#101319] px-3 py-2 text-sm text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                required
              />
            </div>

            {authError && <p className="text-xs text-[#FF704D]">{authError}</p>}

            <button
              type="submit"
              disabled={authLoading}
              className="w-full rounded-md bg-[#FF704D] px-4 py-2.5 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] transition-colors disabled:opacity-60 cursor-pointer"
            >
              {authLoading
                ? 'Authenticating...'
                : authMode === 'setup'
                  ? 'Initialize Workstation & Sign In'
                  : 'Sign In to Case Workspace'}
            </button>
          </form>

          {authStatus && !authStatus.claimed && !authStatus.env_passcode_configured && (
            <p className="mt-4 text-[11px] text-[#9299A5]">
              First-run setup hashes your password with scrypt on the local server and keeps your Bearer session in memory only.
            </p>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-[#252B35] pb-6 md:flex-row md:items-end">
        <div>
          <p className="font-mono text-xs tracking-wider text-[#83D6C5]">
            Evidentiary Fund Attribution
          </p>
          <h1 className="mt-1.5 font-display text-3xl font-bold tracking-tight text-[#E9E4D9]">
            Permanent Fund Token System
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-[#9299A5]">
            Issue immutable, pseudonymous attribution tokens on complaint-linked transactions and trace downstream splits, merges, and cash-outs.
          </p>
        </div>

        <div className="flex items-center gap-4 text-xs">
          <span className="font-mono text-[#9299A5]">
            {user.display_name} · <span className="text-[#83D6C5]">{user.actor_alias}</span>
          </span>
          <button
            type="button"
            onClick={() => {
              setAuthToken(null);
              setUser(null);
              setComplaintDetail(null);
              setTraceGraph(null);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#252B35] bg-[#171B22] px-3 py-1.5 text-xs text-[#E9E4D9] hover:border-[#FF704D] cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>

      {caseError && (
        <div className="mt-6 rounded-xl border border-[#FF704D]/50 bg-[#171B22] p-4 text-xs text-[#FF704D]">
          {caseError}
        </div>
      )}

      <div className="mt-8 grid gap-6 lg:grid-cols-12">
        {/* Left: Authorized Complaints List */}
        <div className="space-y-4 lg:col-span-4">
          <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-5">
            <h2 className="font-display text-sm font-semibold text-[#E9E4D9]">
              Authorized Complaints ({complaints.length})
            </h2>
            <p className="mt-1 text-xs text-[#9299A5]">
              Case-level authorization enforced per assigned investigator.
            </p>

            <div className="mt-4 space-y-3">
              {complaints.map((c) => {
                const active = c.complaint_id === selectedComplaintId;
                return (
                  <button
                    key={c.complaint_id}
                    type="button"
                    onClick={() => handleSelectComplaint(c.complaint_id)}
                    className={`w-full rounded-lg border p-4 text-left transition-colors cursor-pointer ${
                      active
                        ? 'border-[#83D6C5] bg-[#101319]'
                        : 'border-[#252B35] bg-[#101319] hover:border-[#9299A5]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="text-[#83D6C5]">{c.complaint_id}</span>
                      <span className="text-[#E9E4D9] tabular-nums">
                        {formatMinorMoney(c.disputed_amount_minor, c.currency)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm font-semibold text-[#E9E4D9]">{c.title}</p>
                    <p className="mt-1 font-mono text-[11px] text-[#9299A5]">
                      {c.fund_token ? `Token: ${c.fund_token.token_id}` : 'No Fund Token issued yet'}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-5 text-xs leading-relaxed text-[#9299A5]">
            <p className="font-semibold text-[#E9E4D9]">Evidentiary Scope &amp; Privacy</p>
            <p className="mt-1.5">
              Complainant names and raw account numbers stay in restricted complaint storage. Only pseudonymous account aliases (<span className="font-mono text-[#83D6C5]">ACCT-...</span>) and SHA-256 evidence hashes are written to the ledger. Fund Tokens track attribution only and never move funds or freeze accounts.
            </p>
          </div>
        </div>

        {/* Right: Complaint Details + Permanent Fund Token Panel */}
        <div className="space-y-6 lg:col-span-8">
          {complaintDetail && (
            <>
              {/* Complaint Card */}
              <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#252B35] pb-4">
                  <div>
                    <p className="font-mono text-xs text-[#83D6C5]">
                      {complaintDetail.complaint.complaint_id} · {complaintDetail.complaint.category}
                    </p>
                    <h2 className="mt-1 font-display text-xl font-bold text-[#E9E4D9]">
                      {complaintDetail.complaint.title}
                    </h2>
                  </div>

                  {!complaintDetail.fund_token ? (
                    <button
                      type="button"
                      onClick={handleCreateFundToken}
                      disabled={issuingStatus === 'pending' || !complaintDetail.source_transaction}
                      className="inline-flex items-center gap-2 rounded-md bg-[#FF704D] px-4 py-2.5 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] disabled:opacity-60 cursor-pointer"
                    >
                      <Coins className="h-4 w-4" />
                      <span>
                        {issuingStatus === 'pending' ? 'Pending Ledger Commit...' : 'Create Fund Token'}
                      </span>
                    </button>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-[#83D6C5]">
                      <CheckCircle2 className="h-4 w-4" />
                      <span>TOKEN ISSUED</span>
                    </span>
                  )}
                </div>

                {issuanceNotice && (
                  <p className="mt-3 rounded-md border border-[#83D6C5]/40 bg-[#101319] px-3 py-2 text-xs text-[#83D6C5]">
                    {issuanceNotice}
                  </p>
                )}

                <p className="mt-4 text-sm leading-relaxed text-[#E9E4D9]/90">
                  {complaintDetail.complaint.raw_narrative}
                </p>

                <div className="mt-5 grid gap-4 sm:grid-cols-3">
                  <div className="rounded-lg border border-[#252B35] bg-[#101319] p-3.5">
                    <p className="font-mono text-[11px] text-[#9299A5]">Source Transaction</p>
                    <p className="mt-1 font-mono text-xs font-semibold text-[#E9E4D9]">
                      {complaintDetail.complaint.source_txn_ref}
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#252B35] bg-[#101319] p-3.5">
                    <p className="font-mono text-[11px] text-[#9299A5]">Disputed Amount</p>
                    <p className="mt-1 font-mono text-sm font-semibold text-[#FF704D] tabular-nums">
                      {formatMinorMoney(
                        complaintDetail.complaint.disputed_amount_minor,
                        complaintDetail.complaint.currency
                      )}
                    </p>
                    <p className="mt-0.5 font-mono text-[10px] text-[#9299A5] tabular-nums">
                      {complaintDetail.complaint.disputed_amount_minor} minor units
                    </p>
                  </div>
                  <div className="rounded-lg border border-[#252B35] bg-[#101319] p-3.5">
                    <p className="font-mono text-[11px] text-[#9299A5]">Restricted Storage PII</p>
                    <p className="mt-1 font-mono text-xs text-[#E9E4D9]">
                      {complaintDetail.complaint.complainant_account_masked}
                    </p>
                  </div>
                </div>
              </div>

              {/* Fund Token Tracing & Graph Panel */}
              {complaintDetail.fund_token && traceGraph && (
                <>
                  {/* Token Summary Metrics */}
                  <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#252B35] pb-4">
                      <div>
                        <p className="font-mono text-xs text-[#83D6C5]">
                          {complaintDetail.fund_token.token_id}
                        </p>
                        <h3 className="mt-1 font-display text-lg font-semibold text-[#E9E4D9]">
                          Fund Token Attribution &amp; Trace Summary
                        </h3>
                      </div>
                      <button
                        type="button"
                        onClick={handleRebuildFromLedger}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[#252B35] bg-[#101319] px-3 py-1.5 text-xs text-[#E9E4D9] hover:border-[#83D6C5] cursor-pointer"
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        <span>Rebuild from Ledger</span>
                      </button>
                    </div>

                    <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                      <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                        <p className="font-mono text-[11px] text-[#9299A5]">Disputed Principal</p>
                        <p className="mt-1.5 font-display text-2xl font-bold text-[#E9E4D9] tabular-nums">
                          {formatMinorMoney(traceGraph.disputed_amount_minor, traceGraph.currency)}
                        </p>
                      </div>
                      <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                        <p className="font-mono text-[11px] text-[#9299A5]">Traced Downstream</p>
                        <p className="mt-1.5 font-display text-2xl font-bold text-[#83D6C5] tabular-nums">
                          {formatMinorMoney(traceGraph.traced_amount_minor, traceGraph.currency)}
                        </p>
                      </div>
                      <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                        <p className="font-mono text-[11px] text-[#9299A5]">Untraced Remainder</p>
                        <p className="mt-1.5 font-display text-2xl font-bold text-[#F5B749] tabular-nums">
                          {formatMinorMoney(traceGraph.untraced_amount_minor, traceGraph.currency)}
                        </p>
                      </div>
                      <div className="rounded-lg border border-[#252B35] bg-[#101319] p-4">
                        <p className="font-mono text-[11px] text-[#9299A5]">Recorded Cash-Out</p>
                        <p className="mt-1.5 font-display text-2xl font-bold text-[#FF704D] tabular-nums">
                          {formatMinorMoney(traceGraph.recorded_cash_out_minor, traceGraph.currency)}
                        </p>
                      </div>
                    </div>

                    {/* Separate Cash-Out Forecast (never mixed with recorded withdrawals) */}
                    <div className="mt-5 rounded-lg border border-[#F5B749]/35 bg-[#101319] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-semibold text-[#F5B749]">
                          <ShieldAlert className="h-4 w-4" />
                          <span>Separate Cash-Out Forecast (Non-Evidentiary Estimate)</span>
                        </div>
                        <span className="font-mono text-xs text-[#E9E4D9] tabular-nums">
                          {traceGraph.cash_out_forecast.forecast_risk_level} · {traceGraph.cash_out_forecast.forecast_score}/100 · Unwithdrawn At-Risk:{' '}
                          {formatMinorMoney(traceGraph.cash_out_forecast.at_risk_unwithdrawn_minor, traceGraph.currency)}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs text-[#9299A5]">
                        {traceGraph.cash_out_forecast.explanation}
                      </p>
                    </div>
                  </div>

                  {/* Interactive Trace Graph */}
                  <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                    <h3 className="mb-4 font-display text-lg font-semibold text-[#E9E4D9]">
                      Investigator Transaction Graph
                    </h3>
                    <FundTokenGraphSvg graph={traceGraph} />
                  </div>

                  {/* Import Downstream Transactions (CSV / JSON) */}
                  <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
                          Import Downstream Transactions
                        </h3>
                        <p className="mt-0.5 text-xs text-[#9299A5]">
                          Ingest JSON or CSV hop records. Duplicate txn_refs are skipped automatically and out-of-order hops re-sort deterministically.
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            setImportFormat('json');
                            setImportText(SAMPLE_10K_SPLIT_JSON);
                          }}
                          className="rounded-md border border-[#252B35] bg-[#101319] px-3 py-1.5 font-mono text-[11px] text-[#83D6C5] hover:border-[#83D6C5] cursor-pointer"
                        >
                          Fixture: ₹10k Split + ₹3k ATM
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setImportFormat('csv');
                            setImportText(SAMPLE_MIXED_CSV);
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-[#252B35] bg-[#101319] px-3 py-1.5 font-mono text-[11px] text-[#F5B749] hover:border-[#F5B749] cursor-pointer"
                        >
                          <FileSpreadsheet className="h-3 w-3" />
                          <span>Fixture: Mixed Funds CSV</span>
                        </button>
                      </div>
                    </div>

                    <form onSubmit={handleImportTransactions} className="mt-4 space-y-4">
                      <div className="inline-flex rounded-lg border border-[#252B35] bg-[#101319] p-1">
                        {(['json', 'csv'] as const).map((fmt) => (
                          <button
                            key={fmt}
                            type="button"
                            onClick={() => setImportFormat(fmt)}
                            className={`rounded px-3 py-1 font-mono text-xs uppercase cursor-pointer ${
                              importFormat === fmt
                                ? 'bg-[#252B35] text-[#E9E4D9]'
                                : 'text-[#9299A5] hover:text-[#E9E4D9]'
                            }`}
                          >
                            {fmt}
                          </button>
                        ))}
                      </div>

                      <textarea
                        rows={7}
                        value={importText}
                        onChange={(e) => setImportText(e.target.value)}
                        className="w-full rounded-lg border border-[#252B35] bg-[#101319] p-3 font-mono text-xs leading-relaxed text-[#E9E4D9] focus:border-[#83D6C5] focus:outline-none"
                      />

                      <div className="flex flex-wrap items-center justify-between gap-3">
                        {importSummary ? (
                          <span className="font-mono text-xs text-[#83D6C5]">{importSummary}</span>
                        ) : (
                          <span className="font-mono text-xs text-[#9299A5]">
                            Amounts in integer minor units (e.g. 600000 = ₹6,000)
                          </span>
                        )}

                        <button
                          type="submit"
                          disabled={importing}
                          className="inline-flex items-center gap-2 rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold text-[#101319] hover:bg-[#ff8566] disabled:opacity-60 cursor-pointer"
                        >
                          <Upload className="h-3.5 w-3.5" />
                          <span>{importing ? 'Tracing Hops...' : 'Import & Trace Hops'}</span>
                        </button>
                      </div>
                    </form>
                  </div>

                  {/* Permissioned Ledger Event Timeline */}
                  <div className="rounded-xl border border-[#252B35] bg-[#171B22] p-6">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-display text-lg font-semibold text-[#E9E4D9]">
                        Permissioned Ledger Event Timeline ({ledgerEvents.length})
                      </h3>
                      <span className="inline-flex items-center gap-1.5 font-mono text-xs text-[#83D6C5]">
                        <ShieldCheck className="h-4 w-4" />
                        <span>{chainVerified ? 'Hash Chain Verified' : 'Hash Mismatch'}</span>
                      </span>
                    </div>

                    <div className="mt-4 space-y-3">
                      {ledgerEvents.map((ev) => (
                        <div
                          key={ev.event_id}
                          className="rounded-lg border border-[#252B35] bg-[#101319] p-4 font-mono text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-[#83D6C5]">
                              #{ev.seq_no} · {ev.event_type} ({ev.event_id})
                            </span>
                            <span className="text-[#9299A5]">{ev.timestamp}</span>
                          </div>
                          <p className="mt-1.5 text-[#E9E4D9]">
                            Actor: {ev.actor_alias} · Source Alias: {ev.source_account_alias}
                          </p>
                          <p className="mt-1 break-all text-[11px] text-[#9299A5]">
                            Evidence Hash: {ev.evidence_hash}
                          </p>
                          <p className="mt-0.5 break-all text-[11px] text-[#9299A5]">
                            Event Hash: {ev.event_hash} (Prev: {ev.prev_hash.slice(0, 14)}...)
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
