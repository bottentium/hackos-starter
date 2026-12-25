export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface ThreatAnalysis {
  risk_score: number;
  severity: SeverityLevel;
  findings: string[];
  recommended_fix: string;
}

export interface ScanRecord extends ThreatAnalysis {
  id: string;
  user_id: string;
  target_input: string;
  created_at: string;
}
