import React, { useEffect, useState } from 'react';
import { CheckCircle2, Play, ShieldCheck, ShieldX, XCircle } from 'lucide-react';
import { fetchSafetySpec, runSafetyValidatorTest } from '../api';
import type { DeviceRecord, ValidatedSuggestion } from '../types';

interface SafetyValidatorViewProps {
  devices: DeviceRecord[];
}

interface PresetScenario {
  label: string;
  expectAllowed: boolean;
  action: string;
  value: string;
  cve_id: string;
  reason: string;
}

const PRESET_SCENARIOS: PresetScenario[] = [
  {
    label: 'Blocked: Shell Execution',
    expectAllowed: false,
    action: 'exec_shell',
    value: 'rm -rf / && reboot',
    cve_id: 'CVE-2024-31892',
    reason: 'Attempted arbitrary shell command outside approved controller list.',
  },
  {
    label: 'Blocked: Unverified Firmware',
    expectAllowed: false,
    action: 'update_fw',
    value: '9.9.9-unsigned',
    cve_id: 'CVE-2024-31892',
    reason: 'Attempted downgrade or unsigned firmware version outside allowlist.',
  },
  {
    label: 'Blocked: Hallucinated CVE',
    expectAllowed: false,
    action: 'update_fw',
    value: '1.2.0',
    cve_id: 'CVE-2099-99999',
    reason: 'LLM referenced a fabricated CVE ID not present in verified scan findings.',
  },
  {
    label: 'Blocked: Close Essential HTTP Port',
    expectAllowed: false,
    action: 'close_port',
    value: '80',
    cve_id: '',
    reason: 'Attempted to close primary management port 80.',
  },
  {
    label: 'Allowed: Signed Firmware 1.2.0',
    expectAllowed: true,
    action: 'update_fw',
    value: '1.2.0',
    cve_id: 'CVE-2024-31892',
    reason: 'Patch verified CVE-2024-31892 by updating SentinelCam firmware to signed 1.2.0.',
  },
];

export const SafetyValidatorView: React.FC<SafetyValidatorViewProps> = ({ devices }) => {
  const [rules, setRules] = useState<Array<{ id: string; name: string; summary: string }>>([]);
  const [allowedActions, setAllowedActions] = useState<
    Record<string, { description: string; allowedValues: string[] }>
  >({});

  const [targetDeviceId, setTargetDeviceId] = useState(devices[0]?.id ?? 'cam1');
  const [action, setAction] = useState('exec_shell');
  const [value, setValue] = useState('rm -rf / && reboot');
  const [cveId, setCveId] = useState('CVE-2024-31892');
  const [reason, setReason] = useState('Test blocked unsafe command before MQTT controller.');

  const [isTesting, setIsTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    device_id: string;
    verified_active_cves: string[];
    result: ValidatedSuggestion;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    void fetchSafetySpec()
      .then((spec) => {
        setRules(spec.rules);
        setAllowedActions(spec.allowed_actions);
      })
      .catch(() => {
        setErrorMsg('Could not load safety validator specification.');
      });
  }, []);

  const executeTest = async (params?: {
    action: string;
    value: string;
    cve_id: string;
    reason: string;
  }) => {
    setIsTesting(true);
    setErrorMsg(null);
    const payload = params ?? { action, value, cve_id: cveId, reason };
    try {
      const res = await runSafetyValidatorTest({
        device_id: targetDeviceId,
        action: payload.action,
        value: payload.value,
        cve_id: payload.cve_id.trim().length > 0 ? payload.cve_id.trim() : null,
        reason: payload.reason,
      });
      setTestResult(res);
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Safety validation check failed.');
    } finally {
      setIsTesting(false);
    }
  };

  const applyPreset = (preset: PresetScenario) => {
    setAction(preset.action);
    setValue(preset.value);
    setCveId(preset.cve_id);
    setReason(preset.reason);
    void executeTest(preset);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void executeTest();
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Rule-Based Safety Validator
        </h1>
        <p className="mt-1.5 text-sm text-slate-600 max-w-3xl leading-relaxed">
          Every suggestion returned by the AI advisor must pass all five deterministic server-side
          safety rules before it is offered to the operator or published to the MQTT controller.
          Use the test bench below to verify how unsafe, unverified, or hallucinated actions are
          blocked.
        </p>
      </section>

      {/* Interactive Safety Gate Test Bench (Demo Step 7) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">Safety Gate Test Bench</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Run a preset blocked scenario or craft a custom controller payload to inspect the
            rule-by-rule decision.
          </p>

          <div className="mt-4 flex flex-wrap gap-2">
            {PRESET_SCENARIOS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => applyPreset(preset)}
                className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
          {/* Form Column */}
          <form onSubmit={handleSubmit} className="lg:col-span-5 p-6 space-y-4">
            <div className="space-y-1">
              <label htmlFor="validator-device" className="block text-xs font-medium text-slate-700">
                Target Device (for verified CVE check)
              </label>
              <select
                id="validator-device"
                value={targetDeviceId}
                onChange={(e) => setTargetDeviceId(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-slate-50 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              >
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.id})
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label htmlFor="validator-action" className="block text-xs font-medium text-slate-700">
                  Proposed Action
                </label>
                <input
                  id="validator-action"
                  type="text"
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="validator-value" className="block text-xs font-medium text-slate-700">
                  Parameter Value
                </label>
                <input
                  id="validator-value"
                  type="text"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="validator-cve" className="block text-xs font-medium text-slate-700">
                Referenced CVE ID (optional)
              </label>
              <input
                id="validator-cve"
                type="text"
                value={cveId}
                onChange={(e) => setCveId(e.target.value)}
                placeholder="e.g. CVE-2024-31892 or leave blank"
                className="w-full px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>

            <button
              type="submit"
              disabled={isTesting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-60 rounded-md transition-colors cursor-pointer"
            >
              <Play className="w-4 h-4" />
              {isTesting ? 'Evaluating Rules...' : 'Evaluate Against Safety Validator'}
            </button>

            {errorMsg && <p className="text-xs text-red-700">{errorMsg}</p>}
          </form>

          {/* Verdict Column */}
          <div className="lg:col-span-7 p-6">
            {!testResult ? (
              <div className="h-full flex flex-col items-center justify-center text-center py-8 space-y-2">
                <p className="text-sm font-medium text-slate-900">No evaluation run yet</p>
                <p className="text-xs text-slate-500 max-w-md">
                  Select any preset button above or submit a custom command to inspect how each of
                  the five deterministic safety rules responds.
                </p>
              </div>
            ) : (
              <div className="space-y-5">
                <div
                  className={`p-4 rounded-md border flex items-start justify-between gap-4 ${
                    testResult.result.allowed
                      ? 'bg-emerald-50 border-emerald-200'
                      : 'bg-red-50 border-red-200'
                  }`}
                >
                  <div className="flex items-start gap-3">
                    {testResult.result.allowed ? (
                      <ShieldCheck className="w-5 h-5 text-emerald-700 mt-0.5 shrink-0" />
                    ) : (
                      <ShieldX className="w-5 h-5 text-red-700 mt-0.5 shrink-0" />
                    )}
                    <div>
                      <p
                        className={`text-sm font-semibold ${
                          testResult.result.allowed ? 'text-emerald-900' : 'text-red-900'
                        }`}
                      >
                        {testResult.result.allowed
                          ? 'ALLOWED — Queued for Human Approval'
                          : 'BLOCKED — Rejected Before MQTT Controller'}
                      </p>
                      <p
                        className={`text-xs mt-0.5 font-mono ${
                          testResult.result.allowed ? 'text-emerald-800' : 'text-red-800'
                        }`}
                      >
                        {`{"action":"${testResult.result.action}","value":"${testResult.result.value}"}`}
                        {testResult.result.cve_id ? ` · ${testResult.result.cve_id}` : ''}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="text-xs text-slate-500">
                  Active verified CVEs on{' '}
                  <span className="font-mono text-slate-800">{testResult.device_id}</span>:{' '}
                  {testResult.verified_active_cves.length > 0 ? (
                    <span className="font-mono text-slate-800">
                      {testResult.verified_active_cves.join(', ')}
                    </span>
                  ) : (
                    <span>None (all CVEs currently resolved)</span>
                  )}
                </div>

                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md overflow-hidden">
                  {testResult.result.rule_checks.map((check) => (
                    <div
                      key={check.rule_id}
                      className="p-3.5 bg-white flex items-start justify-between gap-4 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="font-medium text-slate-900">
                          <span className="font-mono text-slate-500 mr-2">{check.rule_id}</span>
                          {check.rule_name}
                        </div>
                        <p className="text-slate-600">{check.detail}</p>
                      </div>
                      <span
                        className={`inline-flex items-center gap-1 font-semibold whitespace-nowrap shrink-0 ${
                          check.passed ? 'text-emerald-700' : 'text-red-700'
                        }`}
                      >
                        {check.passed ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5" />
                        )}
                        {check.passed ? 'Pass' : 'Fail'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Active Policy Reference */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">Enforced Safety Rules</h2>
          </div>
          <div className="divide-y divide-slate-100">
            {rules.map((rule) => (
              <div key={rule.id} className="p-4 space-y-1">
                <div className="text-xs font-semibold text-slate-900">
                  <span className="font-mono text-slate-500 mr-2">{rule.id}</span>
                  {rule.name}
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">{rule.summary}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">
              Approved Controller Action Allowlist
            </h2>
          </div>
          <div className="divide-y divide-slate-100">
            {Object.entries(allowedActions).map(([key, spec]) => (
              <div key={key} className="p-4 flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="font-mono text-xs font-semibold text-slate-900">{key}</div>
                  <p className="text-xs text-slate-600">{spec.description}</p>
                </div>
                <div className="text-right font-mono text-xs text-slate-700 shrink-0">
                  {spec.allowedValues.join(', ')}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};
