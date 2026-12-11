import type { FindingRecord, ScoreContribution, Severity } from '../src/types.ts';

/**
 * Section 9: Deterministic Risk Scoring Engine
 * Score S = clamp(100 - sum(w_i * r_i), 0, 100) without double-counting related findings.
 * Weights: Critical 30, High 20, Medium 10, Low 5.
 * Risk contribution r_i:
 *  - confirmed match (unresolved): 1.0
 *  - observation (unresolved): 0.35
 *  - resolved: 0.0
 */

export const SEVERITY_WEIGHTS: Record<Exclude<Severity, 'Minimal'>, number> = {
  Critical: 30,
  High: 20,
  Medium: 10,
  Low: 5,
};

export interface RiskCalculationInput {
  findings: FindingRecord[];
  firmwareKnown: boolean;
  deviceTypeKnown: boolean;
  totalChecks: number;
  completedChecks: number;
  unknownChecks: string[];
}

export interface RiskCalculationOutput {
  score: number;
  severity: Severity;
  confidence: number;
  coverage: number;
  unknown_checks: string[];
  contributions: ScoreContribution[];
}

export function calculateDeterministicRisk(input: RiskCalculationInput): RiskCalculationOutput {
  const { findings, firmwareKnown, deviceTypeKnown, totalChecks, completedChecks, unknownChecks } =
    input;

  // Sort unresolved findings by descending impact so dedup keeps the highest-impact finding in a related group
  const sorted = [...findings].sort((a, b) => {
    const impactA = a.resolved
      ? 0
      : SEVERITY_WEIGHTS[a.severity] * (a.kind === 'confirmed' ? 1 : 0.35);
    const impactB = b.resolved
      ? 0
      : SEVERITY_WEIGHTS[b.severity] * (b.kind === 'confirmed' ? 1 : 0.35);
    return impactB - impactA;
  });

  const seenGroups = new Set<string>();
  const contributions: ScoreContribution[] = [];
  let totalDeduction = 0;

  for (const f of sorted) {
    const weight = SEVERITY_WEIGHTS[f.severity];
    const riskFactor = f.resolved ? 0 : f.kind === 'confirmed' ? 1.0 : 0.35;

    let dedupSkipped = false;
    let deducted = 0;

    if (!f.resolved) {
      if (f.dedup_group && seenGroups.has(f.dedup_group)) {
        dedupSkipped = true;
      } else {
        if (f.dedup_group) {
          seenGroups.add(f.dedup_group);
        }
        deducted = Math.round(weight * riskFactor * 10) / 10;
        totalDeduction += deducted;
      }
    }

    contributions.push({
      finding_id: f.id,
      title: f.title,
      severity: f.severity,
      kind: f.kind,
      weight,
      risk_factor: riskFactor,
      deducted,
      dedup_skipped: dedupSkipped,
    });
  }

  const rawScore = Math.round(100 - totalDeduction);
  const score = Math.max(0, Math.min(100, rawScore));

  // Separate scan coverage calculation (0–100)
  const coverage =
    totalChecks > 0 ? Math.max(0, Math.min(100, Math.round((completedChecks / totalChecks) * 100))) : 0;

  // FR-3: Unknown device type or firmware MUST lower confidence, never treated as safe
  let confidence = 96;
  if (!firmwareKnown) confidence -= 42;
  if (!deviceTypeKnown) confidence -= 24;
  confidence -= unknownChecks.length * 6;
  confidence = Math.max(18, Math.min(98, confidence));

  // Overall severity reflects highest open confirmed finding, or score threshold
  const openConfirmed = findings.filter((f) => !f.resolved && f.kind === 'confirmed');
  let severity: Severity = 'Minimal';
  if (openConfirmed.some((f) => f.severity === 'Critical') || score < 55) {
    severity = 'Critical';
  } else if (openConfirmed.some((f) => f.severity === 'High') || score < 70) {
    severity = 'High';
  } else if (openConfirmed.some((f) => f.severity === 'Medium') || score < 85) {
    severity = 'Medium';
  } else if (findings.some((f) => !f.resolved) || score < 95) {
    severity = 'Low';
  }

  return {
    score,
    severity,
    confidence,
    coverage,
    unknown_checks: unknownChecks,
    contributions,
  };
}
