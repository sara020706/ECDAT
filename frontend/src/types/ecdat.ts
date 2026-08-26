/**
 * Types mirroring the ECDAT backend contract.
 *
 * The evidence/assessment split is preserved on the client deliberately: a UI
 * that flattened them could not show which knowledge base version produced a
 * classification, which is a required part of the explainability contract.
 */

export type QuantumClassification =
  | 'QUANTUM_VULNERABLE'
  | 'QUANTUM_IMPACT'
  | 'QUANTUM_RESILIENT'
  | 'PQC_NATIVE'
  | 'UNKNOWN';

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type SourceType =
  | 'source_code'
  | 'dependency'
  | 'firmware'
  | 'hardware'
  | 'network'
  | 'manual';

export type DetectionMethod =
  | 'ast'
  | 'pattern'
  | 'manifest'
  | 'binary_string'
  | 'simulated'
  | 'mock';

export type CryptoUsage =
  | 'signature'
  | 'key_establishment'
  | 'encryption'
  | 'hashing'
  | 'kdf'
  | 'mac'
  | 'random'
  | 'certificate'
  | 'unknown';

/** What a scanner observed. Raw tokens; never normalised on the client. */
export interface CryptoEvidence {
  evidence_id: string;
  scan_id: string;
  source_type: SourceType;
  locator: string;
  file_path: string | null;
  line: number | null;
  language: string | null;
  component: string | null;
  algorithm: string | null;
  variant: string | null;
  /** null means undetermined. Render as "unknown", never as a guessed value. */
  key_size: number | null;
  curve: string | null;
  mode: string | null;
  hash_algorithm: string | null;
  protocol: string | null;
  library: string | null;
  library_version: string | null;
  usage: CryptoUsage | null;
  is_hardcoded: boolean | null;
  detection_method: DetectionMethod;
  raw_evidence: string;
  /** Detection certainty, never severity. */
  confidence: number;
  rule_id: string;
  discovered_at: string;
}

/** One auditable component of a risk score. */
export interface FactorContribution {
  factor_id: string;
  label: string;
  observed_value: string | null;
  weight: number;
  raw_score: number;
  contribution: number;
  rationale: string;
  was_defaulted: boolean;
}

export interface ExplanationStep {
  step: string;
  statement: string;
  source: string | null;
  references: string[];
}

export interface Recommendation {
  strategy: 'replace' | 'hybrid' | 'parameter_upgrade' | 'no_action' | 'requires_review';
  priority: 'immediate' | 'near_term' | 'planned' | 'monitor' | 'none';
  target_algorithms: string[];
  applicable_role: CryptoUsage | null;
  hybrid_possible: boolean | null;
  rationale: string;
  compatibility_notes: string | null;
  confidence: number;
  references: string[];
  mapping_id: string | null;
}

/** ECDAT's interpretation of one evidence row, under specific versions. */
export interface CryptoAssessment {
  assessment_id: string;
  evidence_id: string;
  knowledge_base_version: string;
  risk_model_version: string;
  resolved_algorithm: string | null;
  algorithm_family: string;
  resolved_usage: CryptoUsage | null;
  quantum_classification: QuantumClassification;
  quantum_rationale: string | null;
  risk_score: number;
  risk_level: RiskLevel;
  risk_factors: FactorContribution[];
  recommendation: Recommendation | null;
  explanation: ExplanationStep[];
  requires_review: boolean;
  review_reasons: string[];
  assessed_at: string;
}

export interface CBOMEntry {
  entry_id: string;
  evidence: CryptoEvidence;
  assessment: CryptoAssessment | null;
  risk_level: RiskLevel;
  quantum_classification: QuantumClassification;
  is_simulated: boolean;
}

export interface HealthResponse {
  status: 'healthy' | 'degraded';
  environment: string;
  knowledge_base_version: string | null;
  risk_model_version?: string;
  knowledge_base_contents?: Record<string, number>;
  error?: string;
}

export interface CapabilitiesResponse {
  phase: number;
  implemented: Record<string, boolean>;
  simulated_in_phase_1: Record<string, string>;
  not_implemented: string[];
  stage: string;
}

export interface KnowledgeVersionResponse {
  knowledge_base_name: string;
  knowledge_base_version: string;
  schema_version: string;
  risk_model_version: string;
  updated_at: string;
  contents: Record<string, number>;
}

export interface AlgorithmSummary {
  id: string;
  display_name: string;
  family: string;
  roles: CryptoUsage[];
  quantum_classification: QuantumClassification;
  quantum_rationale: string | null;
  deprecated: boolean;
  deprecation_note: string | null;
  standard_status: string | null;
  key_size_bands: {
    min: number | null;
    max_exclusive: number | null;
    classical_strength: string;
    note: string | null;
  }[];
  curves: string[];
  references: { label: string; url: string | null }[];
  notes: string | null;
}
