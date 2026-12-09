import type {
  CommunityReport,
  ComplaintCase,
  ContentTypeInput,
  DashboardStats,
  FundTokenRecord,
  FundTokenTraceGraph,
  HealthStatus,
  InvestigatorUser,
  LedgerEventRecord,
  RecordedTransaction,
  ScanResult,
} from '../types/fraud';

const ENV_API_BASE = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');

export function getApiConfig(): { baseUrl: string; mode: 'same_origin_proxy' | 'external_api' } {
  if (!ENV_API_BASE) {
    return { baseUrl: '/api', mode: 'same_origin_proxy' };
  }
  return { baseUrl: ENV_API_BASE, mode: 'external_api' };
}

function buildEndpoint(path: string): string {
  const { baseUrl } = getApiConfig();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${baseUrl}${normalizedPath}`;
}

export class ApiConnectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApiConnectionError';
  }
}

async function requestJson<T>(
  path: string,
  init?: RequestInit & { timeoutMs?: number; bearerToken?: string | null }
): Promise<T> {
  const url = buildEndpoint(path);
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), init?.timeoutMs ?? 6000);

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string>) || {}),
  };
  if (init?.bearerToken) {
    headers.Authorization = `Bearer ${init.bearerToken}`;
  }

  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      headers,
      signal: controller.signal,
    });
  } catch {
    window.clearTimeout(timeout);
    throw new ApiConnectionError(
      'Unable to reach the FraudShield backend API. Check VITE_API_BASE_URL or start the local server.'
    );
  }
  window.clearTimeout(timeout);

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    if (!response.ok) {
      throw new ApiConnectionError(
        'Unable to reach the FraudShield backend API. Check VITE_API_BASE_URL or start the local server.'
      );
    }
  }

  if (!response.ok) {
    const errMsg =
      (payload as { error?: string; detail?: string } | null)?.error ||
      (payload as { detail?: string } | null)?.detail ||
      `Backend returned status ${response.status}.`;
    throw new Error(errMsg);
  }

  return payload as T;
}

export async function checkApiHealth(): Promise<HealthStatus> {
  return requestJson<HealthStatus>('/health', { method: 'GET', timeoutMs: 2500 });
}

export async function scanThreat(content: string, contentType: ContentTypeInput = 'auto'): Promise<ScanResult> {
  return requestJson<ScanResult>('/scan', {
    method: 'POST',
    body: JSON.stringify({ content, content_type: contentType }),
  });
}

export async function fetchScanHistory(limit = 25): Promise<{ items: ScanResult[]; storage_backend: string }> {
  return requestJson<{ items: ScanResult[]; storage_backend: string }>(`/history?limit=${limit}`, {
    method: 'GET',
  });
}

export async function fetchCommunityReports(limit = 25): Promise<{ items: CommunityReport[]; storage_backend: string }> {
  return requestJson<{ items: CommunityReport[]; storage_backend: string }>(`/reports?limit=${limit}`, {
    method: 'GET',
  });
}

export async function submitCommunityReport(payload: {
  category: string;
  content_type: ContentTypeInput;
  target_preview: string;
  description: string;
  reporter_region?: string;
}): Promise<CommunityReport> {
  return requestJson<CommunityReport>('/report', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  return requestJson<DashboardStats>('/stats', { method: 'GET' });
}

// --- Investigator Auth & Permanent Fund Token Endpoints ---

export async function fetchAuthStatus(): Promise<{ claimed: boolean; env_passcode_configured: boolean }> {
  return requestJson<{ claimed: boolean; env_passcode_configured: boolean }>('/auth/status', {
    method: 'GET',
  });
}

export async function setupInvestigator(payload: {
  email: string;
  display_name: string;
  password: string;
}): Promise<{ token: string; user: InvestigatorUser }> {
  return requestJson<{ token: string; user: InvestigatorUser }>('/auth/setup', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function loginInvestigator(payload: {
  email: string;
  password: string;
}): Promise<{ token: string; user: InvestigatorUser }> {
  return requestJson<{ token: string; user: InvestigatorUser }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchComplaints(bearerToken: string): Promise<{ items: ComplaintCase[] }> {
  return requestJson<{ items: ComplaintCase[] }>('/complaints', {
    method: 'GET',
    bearerToken,
  });
}

export async function fetchComplaintDetail(
  complaintId: string,
  bearerToken: string
): Promise<{
  complaint: ComplaintCase;
  source_transaction: RecordedTransaction | null;
  fund_token: FundTokenRecord | null;
}> {
  return requestJson(`/complaints/${encodeURIComponent(complaintId)}`, {
    method: 'GET',
    bearerToken,
  });
}

export async function createFundToken(
  complaintId: string,
  payload: { disputed_amount_minor?: number; idempotency_key?: string },
  bearerToken: string
): Promise<{
  fund_token: FundTokenRecord;
  ledger_event?: LedgerEventRecord;
  idempotent_replay: boolean;
  recovered_from_ledger: boolean;
}> {
  return requestJson(`/complaints/${encodeURIComponent(complaintId)}/fund-token`, {
    method: 'POST',
    body: JSON.stringify(payload),
    bearerToken,
  });
}

export async function fetchFundTokenDetail(
  tokenId: string,
  bearerToken: string
): Promise<{ fund_token: FundTokenRecord; trace: FundTokenTraceGraph }> {
  return requestJson(`/fund-tokens/${encodeURIComponent(tokenId)}`, {
    method: 'GET',
    bearerToken,
  });
}

export async function fetchFundTokenEvents(
  tokenId: string,
  bearerToken: string
): Promise<{ token_id: string; chain_verified: boolean; events: LedgerEventRecord[] }> {
  return requestJson(`/fund-tokens/${encodeURIComponent(tokenId)}/events`, {
    method: 'GET',
    bearerToken,
  });
}

export async function importFundTokenTransactions(
  tokenId: string,
  payload:
    | { format: 'json'; transactions: Array<Record<string, unknown>> }
    | { format: 'csv'; csv_text: string },
  bearerToken: string
): Promise<{
  inserted_count: number;
  duplicates_skipped: number;
  ledger_event: LedgerEventRecord | null;
  graph: FundTokenTraceGraph;
}> {
  return requestJson(`/fund-tokens/${encodeURIComponent(tokenId)}/transactions/import`, {
    method: 'POST',
    body: JSON.stringify(payload),
    bearerToken,
  });
}

export async function rebuildFundTokenGraph(
  tokenId: string,
  bearerToken: string
): Promise<{ rebuilt_from_ledger: boolean; graph: FundTokenTraceGraph }> {
  return requestJson(`/fund-tokens/${encodeURIComponent(tokenId)}/rebuild`, {
    method: 'POST',
    body: JSON.stringify({}),
    bearerToken,
  });
}
