export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export interface User { id: string; email: string; full_name: string; role: string; created_at: string }
export interface HistoryEntry { timestamp: string; user_id: string; action: string; details: Record<string, unknown> }
export interface Investigation {
  id: string; investigation_id: string; title: string; description: string; status: string; owner_id: string
  archived: boolean; created_at: string; updated_at: string; history: HistoryEntry[]; evidence_ids: string[]; threat_ids: string[]
}
export interface Evidence {
  id: string; investigation_id: string; filename: string; content_type: string; size_bytes: number
  sha256_original: string; status: string; uploader_id: string; custodian_id: string; uploaded_at: string
  last_verified_at: string | null; last_computed_hash: string | null; archived: boolean
}
export interface VerifyResult { evidence_id: string; result: string; original_hash: string; current_hash: string | null; verified_at: string; message: string }
export interface CustodyEvent { event_id: string; action: string; timestamp: string; user_id: string; remarks: string; sequence: number; previous_hash: string; current_hash: string }
export interface Threat {
  id: string; threat_id: string; investigation_id: string; evidence_id: string | null; type: string; severity: Severity
  confidence: number | null; created_at: string; title: string; indicators: string[]; explanation: string
  analysis_source: string; details: Record<string, unknown>; ml_prediction?: MlPrediction
}
export interface ShapInfo { available: boolean; reason?: string; method?: string; top_features?: { feature: string; value: number; shap_value: number; pushes_toward: string }[] }
export interface MlPrediction { available: boolean; reason?: string; probability_phishing?: number; label?: string; shap?: ShapInfo }
export interface Alert { id: string; type: string; severity: Severity; title: string; message: string; investigation_id: string; evidence_id: string | null; acknowledged: boolean; occurrences: number; created_at: string }
export interface Stats {
  investigations: { total: number; open: number; under_investigation: number; resolved: number; closed: number }
  evidence: { total: number; verified: number; tampered: number; missing: number; pending: number }
  threats: { total: number; by_severity: Record<Severity, number> }
  alerts: { unacknowledged: number; critical_unacknowledged: number }
  recent_activity: { timestamp: string; investigation_id: string; title: string; action: string }[]
  recent_security_events: { timestamp: string; kind: string; severity: Severity; title: string }[]
  activity_by_day: { date: string; events: number }[]
}
export interface TimelineEvent { timestamp: string; category: string; action: string; description: string; user: string | null }
export interface Report { id: string; investigation_id: string; investigation_ref: string; filename: string; sha256: string; created_at: string }
