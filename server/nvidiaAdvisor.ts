import type { AdviceResponse, DeviceRecord, FindingRecord } from '../src/types.ts';
import { ALLOWED_ACTIONS, validateSuggestionsBatch } from './safetyValidator.ts';

const NVIDIA_CHAT_COMPLETIONS_URL = 'https://integrate.api.nvidia.com/v1/chat/completions';

export const ALLOWED_NVIDIA_MODELS = [
  'nvidia/nemotron-3.5-lightning-30b-a3b',
  'nvidia/nemotron-3.5-bolt-e4b',
  'nvidia/nemotron-3.5-super-vl-120b-a12b',
] as const;

export type AllowedNvidiaModel = (typeof ALLOWED_NVIDIA_MODELS)[number];

const DEFAULT_NVIDIA_MODEL: AllowedNvidiaModel = 'nvidia/nemotron-3.5-lightning-30b-a3b';

interface RawAdvisorJson {
  explanation?: string;
  risk_if_ignored?: string;
  suggestions?: Array<{
    action: string;
    value: string;
    reason: string;
    cve_id?: string | null;
  }>;
}

interface NvidiaChatResponse {
  choices?: Array<{
    message?: {
      content?: string | null;
    };
  }>;
  error?: {
    message?: string;
  };
  detail?: string;
}

export function resolveNvidiaModel(requestedModel?: unknown): string {
  const envModel = process.env.NVIDIA_MODEL?.trim();
  const validEnvModel =
    envModel && /^[a-z0-9._-]+\/[a-z0-9._-]+$/i.test(envModel) ? envModel : undefined;

  if (typeof requestedModel === 'string') {
    const trimmed = requestedModel.trim();
    if (
      (ALLOWED_NVIDIA_MODELS as readonly string[]).includes(trimmed) ||
      (validEnvModel && trimmed === validEnvModel)
    ) {
      return trimmed;
    }
  }

  return validEnvModel ?? DEFAULT_NVIDIA_MODEL;
}

function extractJsonCandidate(rawText: string): string {
  const trimmed = rawText.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  if (fenced) {
    return fenced[1].trim();
  }

  const firstBrace = trimmed.indexOf('{');
  const lastBrace = trimmed.lastIndexOf('}');
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return trimmed.slice(firstBrace, lastBrace + 1);
  }

  return trimmed;
}

export async function generateSecurityAdvice(
  device: DeviceRecord,
  findings: FindingRecord[],
  requestedModel?: unknown
): Promise<AdviceResponse> {
  const apiKey = process.env.NVIDIA_API_KEY?.trim();
  if (!apiKey) {
    throw new Error(
      'NVIDIA_API_KEY is not configured on the server. Add your free NVIDIA API key in Settings > Secrets as NVIDIA_API_KEY.'
    );
  }

  const model = resolveNvidiaModel(requestedModel);
  const openFindings = findings.filter((f) => !f.resolved);

  // FR-9: Send ONLY structured, verified findings (no raw shell commands or unverified guesses)
  const structuredInput = {
    device: {
      id: device.id,
      name: device.name,
      type: device.type,
      vendor: device.vendor,
      firmware: device.firmware ?? 'unknown',
      evidence_confidence_pct: device.confidence,
      scan_coverage_pct: device.latest_coverage ?? 0,
      unknown_checks: device.unknown_checks,
    },
    verified_findings: openFindings.map((f) => ({
      title: f.title,
      kind: f.kind,
      severity: f.severity,
      cve_id: f.cve_id,
      evidence: f.evidence,
      affected_range: f.affected_range,
      detected_value: f.detected_value,
      suggested_remediation_hint: f.remediation_hint ?? null,
    })),
    approved_controller_actions: Object.entries(ALLOWED_ACTIONS).map(([action, spec]) => ({
      action,
      allowed_values: spec.allowedValues,
      description: spec.description,
    })),
  };

  const systemPrompt = [
    'You are the SentinelX IoT Security Advisor for non-technical home users and hardware engineers.',
    'Design principle: You NEVER compute security scores and NEVER invent CVE IDs or findings.',
    'Respond with STRICT JSON ONLY (no markdown, no prose outside the JSON object) matching this exact structure:',
    '{"explanation":"string","risk_if_ignored":"string","suggestions":[{"action":"string","value":"string","reason":"string","cve_id":"string or null"}]}',
    'Rules:',
    '1. explanation: 2-4 concise plain-English sentences explaining what was found, why it matters, and how the fix resolves it.',
    '2. risk_if_ignored: 1-2 short concrete sentences on the impact if left unpatched.',
    '3. suggestions: Use ONLY actions from approved_controller_actions and exact values from allowed_values.',
    '4. Only include a cve_id that appears verbatim in verified_findings; use null for observations without a CVE.',
    '5. If there are no actionable open findings or the device does not support MQTT commands, return an empty suggestions array.',
  ].join('\n');

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30000);

  let rawText = '';
  try {
    const response = await fetch(NVIDIA_CHAT_COMPLETIONS_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        model,
        messages: [
          { role: 'system', content: systemPrompt },
          {
            role: 'user',
            content: `Analyze these verified IoT scan findings and return strict JSON only:\n${JSON.stringify(structuredInput, null, 2)}`,
          },
        ],
        temperature: 0.15,
        top_p: 0.9,
        max_tokens: 2048,
        stream: false,
        ...(model.includes('nemotron-3.5-lightning') || model.includes('reasoning')
          ? { chat_template_kwargs: { enable_thinking: false } }
          : {}),
      }),
      signal: controller.signal,
    });

    const bodyText = await response.text();
    let data: NvidiaChatResponse = {};
    try {
      data = JSON.parse(bodyText) as NvidiaChatResponse;
    } catch {
      // Non-JSON upstream error body handled below
    }

    if (!response.ok) {
      if (response.status === 401 || response.status === 403) {
        throw new Error(
          'NVIDIA API authentication failed (401/403). Verify your NVIDIA_API_KEY in Settings > Secrets.'
        );
      }
      if (response.status === 429) {
        throw new Error(
          'NVIDIA API rate limit reached (429). Wait a moment and try again.'
        );
      }
      const detail = data.error?.message || data.detail || `HTTP ${response.status}`;
      throw new Error(`NVIDIA API error (${response.status}): ${detail}`);
    }

    rawText = (data.choices?.[0]?.message?.content ?? '').trim();
  } catch (err: unknown) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('NVIDIA API request timed out after 30 seconds. Try a faster model such as nvidia/nemotron-3.5-bolt-e4b.');
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
  }

  // Safety Rule 5: If the output is not valid JSON, show the plain explanation and offer no action.
  let parsed: RawAdvisorJson | null = null;
  let validJson = false;
  try {
    const candidate = extractJsonCandidate(rawText);
    const obj = JSON.parse(candidate) as RawAdvisorJson;
    if (obj && typeof obj === 'object' && typeof obj.explanation === 'string') {
      parsed = obj;
      validJson = true;
    }
  } catch {
    validJson = false;
  }

  if (!validJson || !parsed) {
    return {
      device_id: device.id,
      generated_at: new Date().toISOString(),
      model,
      explanation:
        rawText.length > 0
          ? rawText.slice(0, 600)
          : 'The NVIDIA model returned an empty or non-JSON response. No controller actions are offered.',
      risk_if_ignored:
        'Unpatched findings remain active until reviewed and remediated.',
      valid_json_received: false,
      fallback_used: true,
      approved_suggestions: [],
      blocked_suggestions: [],
      input_findings_count: openFindings.length,
    };
  }

  // FR-10: Every LLM suggestion passes through the deterministic rule-based safety validator
  const { approved, blocked } = validateSuggestionsBatch(parsed.suggestions ?? [], openFindings);

  return {
    device_id: device.id,
    generated_at: new Date().toISOString(),
    model,
    explanation: parsed.explanation ?? 'No explanation returned.',
    risk_if_ignored:
      parsed.risk_if_ignored ??
      'Leaving verified IoT weaknesses unpatched exposes devices on your local Wi-Fi network.',
    valid_json_received: true,
    fallback_used: false,
    approved_suggestions: approved,
    blocked_suggestions: blocked,
    input_findings_count: openFindings.length,
  };
}
