import type {
  DataSource,
  ProvisionalDevice,
  ProvisionalEvidenceItem,
  ProvisionalExplanation,
  ProvisionalFinding,
  ProvisionalObservation,
  ProvisionalRemediationSummary,
} from '../contract/types.ts';

export const OFFLINE_EXPLAINER_MODEL_ID = 'sentinelx-offline-deterministic-v1' as const;

export interface ExplanationContext {
  /** Discriminated source label carried from the provisional adapter; never mixed silently. */
  data_source: DataSource;
  device: ProvisionalDevice;
  finding: ProvisionalFinding;
  observation?: ProvisionalObservation | null;
  evidence_items: ProvisionalEvidenceItem[];
  remediation?: ProvisionalRemediationSummary | null;
}

export interface GroundingValidationResult {
  valid: boolean;
  reasons: string[];
  cited_evidence_refs: string[];
  uncited_or_missing_refs: string[];
  uncertainty_disclosed: boolean;
  invented_cve_detected: boolean;
}

export interface GroundedExplanationResult {
  explanation: ProvisionalExplanation;
  data_source: DataSource;
  mode: 'deterministic_offline';
  grounding: GroundingValidationResult;
  uncertainty_notes: string[];
  missing_evidence_refs: string[];
  requires_human_approval: boolean;
}

export interface GroundedPromptInput {
  data_source: DataSource;
  device: {
    device_id: string;
    ip: string;
    vendor: string | null;
    model: string | null;
    firmware: string | null;
    identity_confidence: number;
  };
  finding: {
    finding_id: string;
    check_id: string;
    type: ProvisionalFinding['type'];
    severity: ProvisionalFinding['severity'];
    status: ProvisionalFinding['status'];
    source_refs: string[];
    remediation_id: string | null;
    classification_label?: ProvisionalFinding['classification_label'];
  };
  observation_outcome: ProvisionalObservation['outcome'] | null;
  resolved_evidence: Array<{
    evidence_id: string;
    kind: ProvisionalEvidenceItem['kind'];
    summary: string;
    sanitized_excerpt: string;
  }>;
  missing_evidence_refs: string[];
  uncertainty_notes: string[];
  remediation: ProvisionalRemediationSummary | null;
}
