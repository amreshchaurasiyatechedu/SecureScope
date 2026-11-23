export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type FindingSeverity = "high" | "medium" | "low" | "info";

export interface ScanFinding {
  id: number;
  scan_id: number;
  severity: FindingSeverity;
  category: string;
  title: string;
  evidence: string;
  recommendation: string;
  source: string;
  created_at: string;
  target_url?: string;
}

export interface Scan {
  id: number;
  target_url: string;
  final_url: string | null;
  scan_type: string;
  check_types: string[];
  status: ScanStatus;
  provider: string;
  http_status: number | null;
  redirect_count: number;
  failure_reason: string | null;
  authorization_attested: boolean;
  authorized_at: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  finding_count?: number;
  findings?: ScanFinding[];
  limitations?: string[];
}

export interface ScanPage {
  items: Scan[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanSummary {
  total_scans: number;
  assets_count: number;
  status_counts: Record<ScanStatus, number>;
  severity_counts: Record<FindingSeverity, number>;
  findings_over_time: Array<{ date: string; count: number }>;
  recent_scans: Scan[];
}
