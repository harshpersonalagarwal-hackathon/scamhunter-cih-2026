export type Verdict = "SUSPICIOUS" | "NO_STRONG_EVIDENCE" | "INCONCLUSIVE";

export type CheckStatus = "queued" | "running" | "done" | "failed";

export type UiLanguage = "en" | "hi" | "mr";

export interface HealthResponse {
  status: string;
  version: string;
  rss_mb: number;
  db: string;
  redis: string;
  queue: string;
  ollama: string;
  explainer: string;
  ocr: string;
}

export interface CheckCreateResponse {
  check_id: string;
  status: CheckStatus;
  cached: boolean;
}

export interface EvidenceOut {
  rule_hint: string | null;
  kind: string;
  title: string;
  detail: string;
  weight_hint: number;
  source: string;
  confidence: number;
}

export interface FiredRuleOut {
  id: string;
  weight: number;
  hard: boolean;
  reason_key: string;
}

export interface CheckEvent {
  seq: number;
  step: string;
  status: string;
  summary: string;
  timestamp: string;
}

export interface CheckResultResponse {
  check_id: string;
  status: CheckStatus;
  input_kind: string;
  detected_lang: string | null;
  masked_text: string | null;
  verdict: Verdict | null;
  score: number | null;
  summary: string | null;
  reasons: string[];
  next_steps: string[];
  checked: string[];
  fired_rules: FiredRuleOut[];
  evidence_items: EvidenceOut[];
  explainer_mode: string | null;
  cached: boolean;
  created_at: string;
  completed_at: string | null;
}

export interface DemoScenarioOut {
  name: string;
  title: string;
  description: string;
  input_kind: string;
}

export interface PackCreateInput {
  check_id: string;
  amount_inr: number;
  utr: string;
  incident_time: string;
  bank_or_app: string;
  suspect_identifier: string;
  description: string;
  language: UiLanguage;
}

export interface PackCreateResponse {
  pack_id: string;
  case_id: string;
  manifest_sha256: string;
  pdf_sha256: string;
  download_url: string;
  complaint_text: string;
  created_at: string | null;
}

export interface PackVerifyResponse {
  status: "match" | "modified" | "unknown";
  pack_id: string | null;
  case_id: string | null;
  manifest_sha256: string | null;
  expected_pdf_sha256: string | null;
  pdf_sha256: string;
  warnings?: string[];
}
