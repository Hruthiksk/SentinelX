import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Terminal,
} from 'lucide-react';
import {
  approveAndApplyFix,
  fetchAdvisorModels,
  fetchDeviceFindings,
  fetchDeviceHistory,
  requestAiAdvice,
} from '../api';
import type {
  AdviceResponse,
  ApprovalResponse,
  DeviceRecord,
  FindingRecord,
  ScanRecord,
  ValidatedSuggestion,
} from '../types';

interface DeviceInspectorViewProps {
  devices: DeviceRecord[];
  selectedDeviceId: string;
  onSelectDevice: (deviceId: string) => void;
  onDeviceUpdated: () => Promise<void>;
}

export const DeviceInspectorView: React.FC<DeviceInspectorViewProps> = ({
  devices,
  selectedDeviceId,
  onSelectDevice,
  onDeviceUpdated,
}) => {
  const [device, setDevice] = useState<DeviceRecord | null>(null);
  const [latestScan, setLatestScan] = useState<ScanRecord | null>(null);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [historyScans, setHistoryScans] = useState<ScanRecord[]>([]);
  const [baselineScan, setBaselineScan] = useState<ScanRecord | null>(null);
  const [advice, setAdvice] = useState<AdviceResponse | null>(null);
  const [lastApproval, setLastApproval] = useState<ApprovalResponse | null>(null);
  const [availableModels, setAvailableModels] = useState<string[]>([
    'nvidia/nemotron-3.5-lightning-30b-a3b',
    'nvidia/nemotron-3.5-bolt-e4b',
    'nvidia/nemotron-3.5-super-vl-120b-a12b',
  ]);
  const [selectedModel, setSelectedModel] = useState<string>(
    'nvidia/nemotron-3.5-lightning-30b-a3b'
  );

  const [isLoading, setIsLoading] = useState(true);
  const [isAdvising, setIsAdvising] = useState(false);
  const [applyingKey, setApplyingKey] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [showFormula, setShowFormula] = useState(false);

  const loadDeviceState = async (deviceId: string) => {
    setIsLoading(true);
    setErrorBanner(null);
    try {
      const [findingsRes, historyRes] = await Promise.all([
        fetchDeviceFindings(deviceId),
        fetchDeviceHistory(deviceId),
      ]);
      setDevice(findingsRes.device);
      setLatestScan(findingsRes.latest_scan);
      setFindings(findingsRes.findings);
      setAdvice(findingsRes.cached_advice);
      setHistoryScans(historyRes.scans);
      setBaselineScan(historyRes.baseline_scan);
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : 'Unable to load device findings.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void fetchAdvisorModels()
      .then((res) => {
        const merged = res.default_model && !res.models.includes(res.default_model)
          ? [res.default_model, ...res.models]
          : res.models;
        if (merged.length > 0) setAvailableModels(merged);
        if (res.default_model) setSelectedModel(res.default_model);
      })
      .catch(() => {
        // Keep default allowlist
      });
  }, []);

  useEffect(() => {
    setLastApproval(null);
    if (selectedDeviceId) {
      void loadDeviceState(selectedDeviceId);
    }
  }, [selectedDeviceId]);

  const handleRequestAdvice = async () => {
    if (!device) return;
    setIsAdvising(true);
    setErrorBanner(null);
    try {
      const result = await requestAiAdvice(device.id, selectedModel);
      setAdvice(result);
    } catch (err: unknown) {
      setErrorBanner(
        err instanceof Error
          ? err.message
          : 'Failed to generate AI security explanation. Check NVIDIA_API_KEY in Settings > Secrets.'
      );
    } finally {
      setIsAdvising(false);
    }
  };

  const handleApproveSuggestion = async (suggestion: ValidatedSuggestion) => {
    if (!device) return;
    const key = `${suggestion.action}:${suggestion.value}`;
    setApplyingKey(key);
    setErrorBanner(null);
    try {
      const result = await approveAndApplyFix({
        device_id: device.id,
        action: suggestion.action,
        value: suggestion.value,
        cve_id: suggestion.cve_id,
        reason: suggestion.reason,
      });
      setLastApproval(result);
      await loadDeviceState(device.id);
      await onDeviceUpdated();
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : 'Unable to apply approved fix.');
    } finally {
      setApplyingKey(null);
    }
  };

  if (isLoading && !device) {
    return (
      <div className="space-y-6">
        <div className="h-24 bg-white border border-slate-200 rounded-lg animate-pulse" />
        <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
      </div>
    );
  }

  if (!device) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center">
        <p className="text-sm text-slate-600">Select a discovered device to inspect findings.</p>
      </div>
    );
  }

  const isLowCoverage = (device.latest_coverage ?? 0) < 70;
  const openFindings = findings.filter((f) => !f.resolved);
  const resolvedFindings = findings.filter((f) => f.resolved);
  const totalDelta =
    baselineScan && latestScan ? latestScan.score - baselineScan.score : 0;

  return (
    <div className="space-y-8">
      {/* Device Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-200/70 rounded-lg">
          {devices.map((d) => (
            <button
              key={d.id}
              type="button"
              onClick={() => onSelectDevice(d.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                d.id === device.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {d.name} · <span className="font-mono">{d.latest_score ?? '—'}/100</span>
            </button>
          ))}
        </div>

        <div className="text-xs text-slate-500 font-mono">
          {device.ip} · {device.mac}
        </div>
      </div>

      {errorBanner && (
        <div
          role="alert"
          className="flex items-start gap-3 p-4 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800"
        >
          <ShieldX className="w-4 h-4 text-red-700 mt-0.5 shrink-0" />
          <div>
            <p className="font-semibold text-red-900">Action or Advisor Notice</p>
            <p className="mt-0.5">{errorBanner}</p>
          </div>
        </div>
      )}

      {/* Immediate Before-and-After Verification Banner right after clicking Approve */}
      {lastApproval && (
        <section className="bg-emerald-50 border border-emerald-200 rounded-lg p-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-emerald-900 font-semibold text-sm">
                <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                Fix Applied via MQTT & Verified by Automatic Re-Scan
              </div>
              <p className="text-xs text-emerald-800">
                Published{' '}
                <code className="font-mono bg-white/80 px-1.5 py-0.5 rounded border border-emerald-200">
                  {JSON.stringify(lastApproval.command_sent.payload)}
                </code>{' '}
                to <span className="font-mono">{lastApproval.command_sent.topic}</span>. Board
                acknowledged on <span className="font-mono">{lastApproval.device_ack.topic}</span>.
              </p>
            </div>

            <div className="flex items-center gap-4 shrink-0 font-mono tabular-nums">
              <div className="text-right">
                <div className="text-[11px] font-sans text-emerald-800">Before</div>
                <div className="text-lg font-semibold text-slate-700">
                  {lastApproval.before_scan?.score ?? '—'}/100
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-emerald-700" />
              <div className="text-right">
                <div className="text-[11px] font-sans text-emerald-800">After Re-Scan</div>
                <div className="text-lg font-bold text-emerald-800">
                  {lastApproval.after_scan.score}/100
                </div>
              </div>
              <div className="pl-3 border-l border-emerald-300 text-sm font-bold text-emerald-800">
                {lastApproval.score_delta >= 0 ? `+${lastApproval.score_delta}` : lastApproval.score_delta} pts
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Section 1: Transparent 4-Indicator Risk Breakdown (FR-8 & Section 9) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-6 border-b border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold text-slate-900">{device.name}</h1>
            <p className="mt-1 text-xs text-slate-600">
              {device.vendor} · {device.type} · Sanitized HTTP Banner:{' '}
              <span className="font-mono text-slate-800">{device.http_banner}</span>
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowFormula((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {showFormula ? 'Hide Score Formula' : 'Inspect Score Formula'}
            {showFormula ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
          <div className="p-5">
            <p className="text-xs font-medium text-slate-500">Security Score</p>
            <p
              className={`mt-1.5 text-3xl font-semibold font-mono tabular-nums ${
                isLowCoverage
                  ? 'text-amber-700'
                  : (device.latest_score ?? 0) < 60
                  ? 'text-red-700'
                  : (device.latest_score ?? 0) < 80
                  ? 'text-amber-700'
                  : 'text-emerald-700'
              }`}
            >
              {device.latest_score ?? '—'}
              <span className="text-sm font-normal text-slate-400"> / 100</span>
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {totalDelta > 0 ? (
                <span className="text-emerald-700 font-medium font-mono">
                  +{totalDelta} pts since baseline
                </span>
              ) : (
                'Deterministic risk engine'
              )}
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500">Overall Severity</p>
            <p
              className={`mt-1.5 text-2xl font-semibold ${
                device.latest_severity === 'Critical' || device.latest_severity === 'High'
                  ? 'text-red-700'
                  : device.latest_severity === 'Medium'
                  ? 'text-amber-700'
                  : 'text-emerald-700'
              }`}
            >
              {device.latest_severity ?? 'Unknown'}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {device.confirmed_count} open confirmed · {device.observation_count} observation
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500">Evidence Confidence</p>
            <p className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {device.confidence}%
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {device.firmware ? `Firmware ${device.firmware} identified` : 'Lowered: unknown firmware'}
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500">Scan Coverage</p>
            <p
              className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
                isLowCoverage ? 'text-amber-700' : 'text-slate-900'
              }`}
            >
              {device.latest_coverage ?? 0}%
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {device.unknown_checks.length === 0
                ? 'All 6 security probes verified'
                : `${device.unknown_checks.length} unknown check(s)`}
            </p>
          </div>
        </div>

        {/* Low Coverage Warning (Section 9 requirement) */}
        {isLowCoverage && (
          <div className="px-6 py-4 bg-amber-50 border-t border-amber-200 flex items-start gap-3 text-xs text-amber-900">
            <AlertTriangle className="w-4 h-4 text-amber-700 mt-0.5 shrink-0" />
            <div>
              <p className="font-semibold">
                Incomplete Scan Coverage — High Score Does Not Mean Verified Safe
              </p>
              <ul className="mt-1 space-y-0.5 text-amber-800 list-disc list-inside">
                {device.unknown_checks.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* Expandable Deterministic Formula Breakdown */}
        {showFormula && latestScan && (
          <div className="px-6 py-5 bg-slate-50 border-t border-slate-200 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-900">
                Deterministic Formula: S = clamp(100 − Σ(wᵢ × rᵢ), 0, 100)
              </p>
              <p className="text-xs text-slate-500 font-mono">
                Weights: Critical 30 · High 20 · Medium 10 · Low 5 | Confirmed r=1.0 · Observation r=0.35
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-4">Finding</th>
                    <th className="py-2 px-3">Kind</th>
                    <th className="py-2 px-3 text-right">Weight (wᵢ)</th>
                    <th className="py-2 px-3 text-right">Factor (rᵢ)</th>
                    <th className="py-2 pl-3 text-right">Deduction</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 font-mono tabular-nums">
                  {latestScan.contributions.map((c) => (
                    <tr key={c.finding_id}>
                      <td className="py-2 pr-4 font-sans text-slate-800">{c.title}</td>
                      <td className="py-2 px-3 font-sans text-slate-600">{c.kind}</td>
                      <td className="py-2 px-3 text-right text-slate-700">{c.weight}</td>
                      <td className="py-2 px-3 text-right text-slate-700">{c.risk_factor.toFixed(2)}</td>
                      <td className="py-2 pl-3 text-right">
                        {c.dedup_skipped ? (
                          <span className="font-sans text-slate-500">0 (deduplicated)</span>
                        ) : c.deducted > 0 ? (
                          <span className="text-red-700 font-semibold">−{c.deducted}</span>
                        ) : (
                          <span className="text-emerald-700">0 (resolved)</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Section 2: Evidence-Backed Findings & Observations (FR-5, FR-6) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Verified Findings & Evidence
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Confirmed matches link detected device values to CVE records. Open ports alone are
              labelled strictly as observations.
            </p>
          </div>
          <div className="text-xs text-slate-600 font-mono tabular-nums">
            {openFindings.length} active · {resolvedFindings.length} verified resolved
          </div>
        </div>

        <div className="divide-y divide-slate-100">
          {findings.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No findings recorded in the latest scan.
            </div>
          ) : (
            findings.map((finding) => (
              <div
                key={finding.id}
                className={`p-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4 ${
                  finding.resolved ? 'bg-slate-50/60' : 'bg-white'
                }`}
              >
                <div className="space-y-1.5 max-w-3xl">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={
                        finding.resolved
                          ? 'text-emerald-700 font-semibold'
                          : finding.kind === 'confirmed'
                          ? 'text-red-700 font-semibold'
                          : 'text-amber-700 font-medium'
                      }
                    >
                      {finding.resolved
                        ? 'Resolved'
                        : finding.kind === 'confirmed'
                        ? 'Confirmed Match'
                        : 'Observation'}
                    </span>
                    <span className="text-slate-300" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-medium text-slate-700">{finding.severity}</span>
                    {finding.cve_id && (
                      <>
                        <span className="text-slate-300" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono font-semibold text-slate-900">
                          {finding.cve_id}
                        </span>
                      </>
                    )}
                    {finding.affected_range && (
                      <>
                        <span className="text-slate-300" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-slate-500">
                          Affected {finding.affected_range}
                        </span>
                      </>
                    )}
                  </div>

                  <h3
                    className={`text-sm font-semibold ${
                      finding.resolved ? 'text-slate-500 line-through' : 'text-slate-900'
                    }`}
                  >
                    {finding.title}
                  </h3>

                  <p className="text-xs text-slate-600 leading-relaxed">{finding.evidence}</p>
                </div>

                <div className="shrink-0 text-left lg:text-right font-mono text-xs">
                  <div className="text-slate-500">Detected</div>
                  <div className="text-slate-900 font-medium mt-0.5">{finding.detected_value}</div>
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Section 3: AI Security Advisor & Human-Approved Controller Remediation */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              AI Security Advisor & Approved Remediation
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Only verified findings are sent to the LLM. Every suggested command passes the 5-rule
              safety validator before an Approve button is shown.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <label htmlFor="nvidia-model-select" className="sr-only">
              NVIDIA NIM Model
            </label>
            <select
              id="nvidia-model-select"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              disabled={isAdvising}
              className="px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-300 rounded-md text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
            >
              {availableModels.map((modelId) => (
                <option key={modelId} value={modelId}>
                  {modelId}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={handleRequestAdvice}
              disabled={isAdvising}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Sparkles className="w-4 h-4" />
              {isAdvising
                ? 'Generating Explanation...'
                : advice
                ? 'Refresh AI Explanation'
                : 'Explain & Suggest Fix'}
            </button>
          </div>
        </div>

        <div className="p-6">
          {isAdvising ? (
            <div className="space-y-3 py-2">
              <div className="h-4 w-3/4 bg-slate-100 rounded animate-pulse" />
              <div className="h-4 w-full bg-slate-100 rounded animate-pulse" />
              <div className="h-4 w-2/3 bg-slate-100 rounded animate-pulse" />
              <p className="text-xs text-slate-500 pt-2">
                Sending {openFindings.length} verified finding(s) to NVIDIA NIM ({selectedModel})
                and validating returned JSON commands...
              </p>
            </div>
          ) : !advice ? (
            <div className="py-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900">
                Ready to explain verified findings in plain language
              </p>
              <p className="text-xs text-slate-500 max-w-lg mx-auto">
                Click &ldquo;Explain &amp; Suggest Fix&rdquo; to request a structured JSON
                remediation plan for <span className="font-medium text-slate-700">{device.name}</span>.
                No changes are ever applied without your explicit approval.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Plain-language explanation & risk if ignored */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 pb-6 border-b border-slate-100">
                <div className="lg:col-span-2 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-500">
                    Plain-Language Explanation
                  </h3>
                  <p className="text-sm text-slate-800 leading-relaxed">{advice.explanation}</p>
                </div>

                <div className="space-y-2 lg:border-l lg:border-slate-100 lg:pl-6">
                  <h3 className="text-xs font-semibold text-slate-500">Risk If Ignored</h3>
                  <p className="text-sm text-slate-700 leading-relaxed">{advice.risk_if_ignored}</p>
                  <p className="text-[11px] text-slate-400 pt-1 font-mono">
                    {advice.model} · {advice.input_findings_count} verified finding(s) · JSON{' '}
                    {advice.valid_json_received ? 'valid' : 'fallback mode'}
                  </p>
                </div>
              </div>

              {/* Safety-Validated Controller Actions */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Safety-Validated Controller Actions ({advice.approved_suggestions.length})
                  </h3>
                  <span className="text-xs text-emerald-700 font-medium flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Passed 5-rule Safety Validator
                  </span>
                </div>

                {advice.approved_suggestions.length === 0 ? (
                  <div className="p-4 rounded-md bg-slate-50 border border-slate-200 flex items-start gap-3 text-xs text-slate-600">
                    <Info className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                    <span>
                      No automated controller actions are currently required or supported for this
                      device.
                    </span>
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-md overflow-hidden">
                    {advice.approved_suggestions.map((sug) => {
                      const key = `${sug.action}:${sug.value}`;
                      const isApplying = applyingKey === key;
                      return (
                        <div
                          key={key}
                          className="p-4 bg-white flex flex-col md:flex-row md:items-center justify-between gap-4"
                        >
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <span className="font-mono font-semibold text-slate-900">
                                {sug.action} → {sug.value}
                              </span>
                              {sug.cve_id && (
                                <>
                                  <span className="text-slate-300">·</span>
                                  <span className="font-mono text-slate-600">{sug.cve_id}</span>
                                </>
                              )}
                              <span className="text-slate-300">·</span>
                              <span className="text-emerald-700 font-medium">Safety Checked</span>
                            </div>
                            <p className="text-xs text-slate-600">{sug.reason}</p>
                            <div className="text-[11px] font-mono text-slate-500 flex items-center gap-1.5">
                              <Terminal className="w-3 h-3" />
                              MQTT Topic: sentinelx/{device.id}/command · Payload:{' '}
                              {`{"action":"${sug.action}","value":"${sug.value}"}`}
                            </div>
                          </div>

                          <button
                            type="button"
                            onClick={() => handleApproveSuggestion(sug)}
                            disabled={applyingKey !== null}
                            className="px-4 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                          >
                            {isApplying ? 'Applying & Re-Scanning...' : 'Approve & Apply Fix'}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Blocked Suggestions if LLM produced any unsafe item */}
              {advice.blocked_suggestions.length > 0 && (
                <div className="space-y-2 pt-2">
                  <h3 className="text-xs font-semibold text-red-800">
                    Blocked by Safety Validator ({advice.blocked_suggestions.length})
                  </h3>
                  <div className="divide-y divide-red-200 border border-red-200 rounded-md bg-red-50/50">
                    {advice.blocked_suggestions.map((sug, idx) => (
                      <div key={`${sug.action}-${idx}`} className="p-3.5 text-xs space-y-1">
                        <div className="font-mono font-semibold text-red-900">
                          BLOCKED: {sug.action} = {sug.value}
                        </div>
                        <ul className="text-red-800 list-disc list-inside">
                          {sug.rejection_reasons.map((r) => (
                            <li key={r}>{r}</li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Section 4: Before & After Verification History (FR-14) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Before & After Scan History
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Tracks every discovery scan and automatic post-fix verification re-scan for{' '}
              {device.name}.
            </p>
          </div>
          {baselineScan && latestScan && historyScans.length > 1 && (
            <div className="flex items-center gap-3 font-mono text-xs tabular-nums">
              <span className="text-slate-500">Baseline {baselineScan.score}/100</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
              <span className="font-semibold text-emerald-700">
                Latest {latestScan.score}/100 ({totalDelta >= 0 ? `+${totalDelta}` : totalDelta})
              </span>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                <th className="py-3 px-5">Timestamp</th>
                <th className="py-3 px-4">Scan Type</th>
                <th className="py-3 px-4">Firmware</th>
                <th className="py-3 px-4 text-right">Score</th>
                <th className="py-3 px-4 text-right">Coverage</th>
                <th className="py-3 px-4">Findings Summary</th>
                <th className="py-3 px-5">Trigger</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {historyScans
                .slice()
                .reverse()
                .map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-5 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {new Date(scan.timestamp).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-900 whitespace-nowrap">
                      {scan.status === 'verification_rescan' ? 'Verification Re-Scan' : 'Discovery Scan'}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700">
                      {scan.firmware_snapshot ?? 'unknown'}
                    </td>
                    <td className="py-3 px-4 text-right font-mono font-semibold tabular-nums text-slate-900">
                      {scan.score}/100
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                      {scan.coverage}%
                    </td>
                    <td className="py-3 px-4 text-slate-600 tabular-nums whitespace-nowrap">
                      {scan.findings_summary.confirmed_open} open ·{' '}
                      <span className="text-emerald-700 font-medium">
                        {scan.findings_summary.resolved} resolved
                      </span>
                    </td>
                    <td className="py-3 px-5 text-slate-600">{scan.trigger_note}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
