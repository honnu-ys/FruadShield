export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';
export type ContentTypeInput = 'auto' | 'url' | 'message';
export type SeverityLevel = 'low' | 'medium' | 'high';

export interface ThreatIndicator {
  id: string;
  title: string;
  severity: SeverityLevel;
  weight: number;
  evidence: string;
  explanation: string;
}

export interface UrlMetadata {
  normalized_url: string;
  scheme: string;
  hostname: string;
  is_trusted_brand_domain: boolean;
  https_note: string;
}

export interface ScanResult {
  scan_id: string;
  timestamp: string;
  content_type: 'url' | 'message';
  input_preview: string;
  risk_score: number;
  risk_level: RiskLevel;
  summary: string;
  indicators: ThreatIndicator[];
  recommendations: string[];
  extracted_urls?: string[];
  url_metadata?: UrlMetadata | null;
  analysis_mode: string;
  storage_backend: string;
  limitations_note: string;
  is_demo?: boolean;
}

export interface CommunityReport {
  report_id: string;
  timestamp: string;
  category: string;
  content_type: string;
  target_preview: string;
  description: string;
  risk_level: RiskLevel;
  risk_score: number;
  reporter_region: string;
  storage_backend: string;
  is_demo?: boolean;
}

export interface DashboardStats {
  total_scans: number;
  live_scan_count: number;
  demo_scan_count: number;
  total_reports: number;
  live_report_count: number;
  high_risk_count: number;
  medium_risk_count: number;
  low_risk_count: number;
  average_risk_score: number;
  channel_split: {
    url: number;
    message: number;
  };
  storage_backend: string;
  has_demo_records: boolean;
}

export interface HealthStatus {
  status: string;
  service: string;
  storage_backend: string;
  engine: string;
}

// Permanent Fund Token & Investigator Case Types
export interface InvestigatorUser {
  investigator_id: string;
  email: string;
  display_name: string;
  role: 'lead_investigator' | 'case_investigator';
  actor_alias: string;
}

export interface RecordedTransaction {
  txn_ref: string;
  account_alias: string;
  amount_minor: number;
  currency: string;
  recorded_at: string;
  verified: number;
}

export interface FundTokenRecord {
  token_id: string;
  complaint_id: string;
  source_txn_ref: string;
  source_account_alias: string;
  amount_minor: number;
  currency: string;
  status: 'PENDING' | 'ISSUED';
  issued_by_alias: string;
  idempotency_key: string;
  evidence_hash: string;
  created_at: string;
}

export interface ComplaintCase {
  complaint_id: string;
  title: string;
  category: string;
  complainant_name: string;
  complainant_account_masked: string;
  raw_narrative: string;
  source_txn_ref: string;
  source_account_alias: string;
  currency: string;
  disputed_amount_minor: number;
  assigned_investigator_id: string;
  status: string;
  created_at: string;
  fund_token?: FundTokenRecord | null;
}

export interface LedgerEventRecord {
  event_id: string;
  token_id: string;
  seq_no: number;
  event_type: string;
  timestamp: string;
  actor_alias: string;
  source_account_alias: string;
  evidence_hash: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
}

export interface TraceGraphNode {
  id: string;
  kind: 'SOURCE' | 'INTERMEDIATE' | 'CASH_OUT';
  tainted_received_minor: number;
  tainted_remaining_minor: number;
  clean_received_minor: number;
  is_mixed: boolean;
}

export interface TraceGraphEdge {
  txn_ref: string;
  from_alias: string;
  to_alias: string;
  recorded_amount_minor: number;
  attributed_minor: number;
  txn_type: 'TRANSFER' | 'CASH_OUT' | 'REVERSAL';
  attribution_type: 'OBSERVED' | 'INFERRED' | 'CASH_OUT' | 'REVERSAL';
  txn_timestamp: string;
  parent_txn_ref?: string | null;
  reversed?: boolean;
}

export interface TraceMissingLink {
  txn_ref: string;
  from_alias: string;
  to_alias: string;
  recorded_amount_minor: number;
  reason: string;
}

export interface CashOutForecast {
  forecast_risk_level: RiskLevel;
  forecast_score: number;
  at_risk_unwithdrawn_minor: number;
  is_forecast: true;
  explanation: string;
}

export interface FundTokenTraceGraph {
  token_id: string;
  currency: string;
  allocation_rule: string;
  disputed_amount_minor: number;
  traced_amount_minor: number;
  untraced_amount_minor: number;
  recorded_cash_out_minor: number;
  nodes: TraceGraphNode[];
  edges: TraceGraphEdge[];
  missing_links: TraceMissingLink[];
  cash_out_forecast: CashOutForecast;
}
