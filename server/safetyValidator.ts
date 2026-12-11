import type {
  FindingRecord,
  LlmSuggestionRaw,
  RuleCheckResult,
  ValidatedSuggestion,
} from '../src/types.ts';

/**
 * Section 8: Deterministic Rule-Based Safety Validator
 * 1. Only allow actions from an approved allowlist.
 * 2. Only allow values from an approved range or list per action.
 * 3. Reject any CVE ID that is not in the verified findings for this device.
 * 4. Never apply an action without explicit user approval (enforced via approval endpoint).
 * 5. If LLM output is not valid JSON, return plain explanation and zero actionable commands.
 */

export const ALLOWED_ACTIONS: Record<
  string,
  {
    description: string;
    allowedValues: string[];
  }
> = {
  update_fw: {
    description: 'Update device firmware to a verified signed release',
    allowedValues: ['1.2.0', '2.4.1', '3.1.0'],
  },
  disable_default_login: {
    description: 'Disable factory default admin credentials',
    allowedValues: ['true'],
  },
  close_port: {
    description: 'Close an exposed non-essential management port',
    allowedValues: ['23', '21', '8080', '554'],
  },
  enable_tls: {
    description: 'Enable TLS transport encryption for MQTT telemetry',
    allowedValues: ['true'],
  },
  rotate_mqtt_token: {
    description: 'Rotate device MQTT authentication token',
    allowedValues: ['auto'],
  },
};

export const SAFETY_RULES_SPEC = [
  {
    id: 'RULE-01',
    name: 'Approved Action Allowlist',
    summary:
      'Only allowlisted controller commands (update_fw, disable_default_login, close_port, enable_tls, rotate_mqtt_token) may pass. Arbitrary shell, reset, or reboot commands are blocked.',
  },
  {
    id: 'RULE-02',
    name: 'Signed Value & Port Bounds',
    summary:
      'Every parameter value is checked against signed firmware versions or safe non-essential ports. Unverified firmware URLs, unknown versions, or essential ports (80/443/1883) are rejected.',
  },
  {
    id: 'RULE-03',
    name: 'Verified CVE Binding',
    summary:
      'If a suggestion references a CVE ID, that exact CVE ID must exist in the verified scanner findings for the target device. Hallucinated or cross-device CVEs are blocked.',
  },
  {
    id: 'RULE-04',
    name: 'Mandatory Human Approval Gate',
    summary:
      'The LLM advisor can only propose validated candidates. No MQTT command is published until the user explicitly clicks Approve in the dashboard.',
  },
  {
    id: 'RULE-05',
    name: 'Strict JSON Schema Fallback',
    summary:
      'Malformed, non-JSON, or schema-breaking LLM responses automatically fall back to plain-language explanation with zero executable actions.',
  },
];

export function validateSingleSuggestion(
  suggestion: LlmSuggestionRaw,
  verifiedFindings: FindingRecord[]
): ValidatedSuggestion {
  const action = typeof suggestion.action === 'string' ? suggestion.action.trim() : '';
  const value = typeof suggestion.value === 'string' ? suggestion.value.trim() : String(suggestion.value ?? '').trim();
  const reason =
    typeof suggestion.reason === 'string' && suggestion.reason.trim().length > 0
      ? suggestion.reason.trim().slice(0, 280)
      : 'No rationale provided.';
  const cveId =
    typeof suggestion.cve_id === 'string' && suggestion.cve_id.trim().length > 0
      ? suggestion.cve_id.trim().toUpperCase()
      : null;

  const ruleChecks: RuleCheckResult[] = [];
  const rejectionReasons: string[] = [];

  // Rule 1: Action allowlist
  const actionSpec = ALLOWED_ACTIONS[action];
  if (actionSpec) {
    ruleChecks.push({
      rule_id: 'RULE-01',
      rule_name: 'Approved Action Allowlist',
      passed: true,
      detail: `Action "${action}" is on the approved controller allowlist.`,
    });
  } else {
    const msg = `Action "${action || '(empty)'}" is not in the approved controller allowlist.`;
    rejectionReasons.push(msg);
    ruleChecks.push({
      rule_id: 'RULE-01',
      rule_name: 'Approved Action Allowlist',
      passed: false,
      detail: msg,
    });
  }

  // Rule 2: Approved value range/list
  if (actionSpec && actionSpec.allowedValues.includes(value)) {
    ruleChecks.push({
      rule_id: 'RULE-02',
      rule_name: 'Signed Value & Port Bounds',
      passed: true,
      detail: `Value "${value}" is verified for "${action}".`,
    });
  } else {
    const msg = actionSpec
      ? `Value "${value || '(empty)'}" is outside the allowed set [${actionSpec.allowedValues.join(', ')}] for "${action}".`
      : `Value "${value || '(empty)'}" cannot be verified because action "${action}" is disallowed.`;
    rejectionReasons.push(msg);
    ruleChecks.push({
      rule_id: 'RULE-02',
      rule_name: 'Signed Value & Port Bounds',
      passed: false,
      detail: msg,
    });
  }

  // Rule 3: Verified CVE binding
  const verifiedCves = new Set(
    verifiedFindings
      .filter((f) => !f.resolved && f.cve_id)
      .map((f) => (f.cve_id as string).toUpperCase())
  );

  if (cveId === null) {
    ruleChecks.push({
      rule_id: 'RULE-03',
      rule_name: 'Verified CVE Binding',
      passed: true,
      detail: 'Action targets a verified configuration or port observation without inventing a CVE ID.',
    });
  } else if (verifiedCves.has(cveId)) {
    ruleChecks.push({
      rule_id: 'RULE-03',
      rule_name: 'Verified CVE Binding',
      passed: true,
      detail: `${cveId} matches an active verified scanner finding for this device.`,
    });
  } else {
    const msg = `CVE ID "${cveId}" does not exist in this device's verified scanner findings.`;
    rejectionReasons.push(msg);
    ruleChecks.push({
      rule_id: 'RULE-03',
      rule_name: 'Verified CVE Binding',
      passed: false,
      detail: msg,
    });
  }

  // Rule 4: Human approval gate (always enforced by architecture)
  ruleChecks.push({
    rule_id: 'RULE-04',
    rule_name: 'Mandatory Human Approval Gate',
    passed: true,
    detail: 'Queued for explicit operator approval; automatic device execution is disabled.',
  });

  // Rule 5: Payload structure sanity (no shell metacharacters)
  const hasInjectionChars = /[;&|`$<>\\]/.test(action) || /[;&|`$<>\\]/.test(value);
  if (!hasInjectionChars) {
    ruleChecks.push({
      rule_id: 'RULE-05',
      rule_name: 'Strict Payload Sanitization',
      passed: true,
      detail: 'Command fields contain no shell metacharacters or control payloads.',
    });
  } else {
    const msg = 'Command fields contain forbidden shell or control metacharacters.';
    rejectionReasons.push(msg);
    ruleChecks.push({
      rule_id: 'RULE-05',
      rule_name: 'Strict Payload Sanitization',
      passed: false,
      detail: msg,
    });
  }

  return {
    action,
    value,
    reason,
    cve_id: cveId,
    allowed: rejectionReasons.length === 0,
    rejection_reasons: rejectionReasons,
    rule_checks: ruleChecks,
  };
}

export function validateSuggestionsBatch(
  suggestions: unknown,
  verifiedFindings: FindingRecord[]
): { approved: ValidatedSuggestion[]; blocked: ValidatedSuggestion[] } {
  if (!Array.isArray(suggestions)) {
    return { approved: [], blocked: [] };
  }

  const approved: ValidatedSuggestion[] = [];
  const blocked: ValidatedSuggestion[] = [];
  const seenKeys = new Set<string>();

  for (const item of suggestions) {
    if (!item || typeof item !== 'object') continue;
    const validated = validateSingleSuggestion(item as LlmSuggestionRaw, verifiedFindings);
    const dedupKey = `${validated.action}:${validated.value}`;
    if (seenKeys.has(dedupKey)) continue;
    seenKeys.add(dedupKey);

    if (validated.allowed) {
      approved.push(validated);
    } else {
      blocked.push(validated);
    }
  }

  return { approved, blocked };
}
