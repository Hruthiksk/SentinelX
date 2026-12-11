import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type { DeviceRecord, Severity } from '../types';

interface OverviewViewProps {
  configuredSubnet: string;
  devices: DeviceRecord[];
  isScanning: boolean;
  scanError: string | null;
  lastScanNotice: string | null;
  onRunScan: (subnet: string) => Promise<void>;
  onSelectDevice: (deviceId: string) => void;
  onResetDemo: () => Promise<void>;
  isResetting: boolean;
}

function severityTextClass(severity: Severity | null): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-700 font-semibold';
    case 'High':
      return 'text-red-600 font-semibold';
    case 'Medium':
      return 'text-amber-700 font-medium';
    case 'Low':
      return 'text-slate-700 font-medium';
    case 'Minimal':
      return 'text-emerald-700 font-semibold';
    default:
      return 'text-slate-500';
  }
}

function scoreColorClass(score: number | null, coverage: number | null): string {
  if (score === null) return 'text-slate-500';
  if (coverage !== null && coverage < 70) return 'text-amber-700';
  if (score < 60) return 'text-red-700';
  if (score < 80) return 'text-amber-700';
  return 'text-emerald-700';
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  configuredSubnet,
  devices,
  isScanning,
  scanError,
  lastScanNotice,
  onRunScan,
  onSelectDevice,
  onResetDemo,
  isResetting,
}) => {
  const [subnetInput, setSubnetInput] = useState(configuredSubnet);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'vulnerable' | 'unverified'>('all');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onRunScan(subnetInput);
  };

  const handleTestPublicRange = async () => {
    setSubnetInput('8.8.8.0/24');
    await onRunScan('8.8.8.0/24');
  };

  const totalConfirmedCves = devices.reduce((sum, d) => sum + d.confirmed_count, 0);
  const scoredDevices = devices.filter((d) => d.latest_score !== null);
  const avgScore =
    scoredDevices.length > 0
      ? Math.round(
          scoredDevices.reduce((sum, d) => sum + (d.latest_score ?? 0), 0) / scoredDevices.length
        )
      : 0;
  const lowCoverageCount = devices.filter(
    (d) => d.latest_coverage !== null && d.latest_coverage < 70
  ).length;

  const filteredDevices = devices.filter((device) => {
    const q = searchQuery.trim().toLowerCase();
    const matchesQuery =
      q.length === 0 ||
      device.name.toLowerCase().includes(q) ||
      device.ip.includes(q) ||
      device.mac.toLowerCase().includes(q) ||
      (device.firmware ?? 'unknown').toLowerCase().includes(q);

    if (!matchesQuery) return false;
    if (statusFilter === 'vulnerable') return device.confirmed_count > 0;
    if (statusFilter === 'unverified')
      return device.latest_coverage !== null && device.latest_coverage < 70;
    return true;
  });

  const demoBoard = devices.find((d) => d.is_demo_board) ?? devices[0];

  return (
    <div className="space-y-8">
      {/* Section 1: Authorized Subnet Discovery Bar */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="space-y-1.5 max-w-2xl">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 text-balance">
              Local IoT Discovery & Risk Assessment
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed">
              Scan an authorized private local subnet via ARP and Nmap banner probing, match
              firmware against verified local CVE records, explain risks in plain language, and
              verify approved fixes over MQTT.
            </p>
          </div>

          <form
            onSubmit={handleSubmit}
            className="flex flex-wrap sm:flex-nowrap items-center gap-3 shrink-0"
          >
            <div className="flex flex-col gap-1">
              <label
                htmlFor="subnet-input"
                className="text-xs font-medium text-slate-600"
              >
                Authorized Private Subnet (CIDR)
              </label>
              <input
                id="subnet-input"
                type="text"
                value={subnetInput}
                onChange={(e) => setSubnetInput(e.target.value)}
                placeholder="192.168.43.0/24"
                className="w-52 px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white transition-colors"
              />
            </div>

            <div className="flex items-end gap-2 self-end">
              <button
                type="submit"
                disabled={isScanning}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Radar className={`w-4 h-4 ${isScanning ? 'animate-spin' : ''}`} />
                {isScanning ? 'Scanning...' : 'Scan Subnet'}
              </button>

              <button
                type="button"
                onClick={handleTestPublicRange}
                disabled={isScanning}
                className="px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Test Public IP Block
              </button>
            </div>
          </form>
        </div>

        {scanError && (
          <div
            role="alert"
            className="mt-5 flex items-start gap-3 p-4 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
          >
            <ShieldAlert className="w-4 h-4 text-red-700 mt-0.5 shrink-0" />
            <div className="space-y-1">
              <p className="font-semibold text-red-900">Scan Rejected by Subnet Policy</p>
              <p>{scanError}</p>
            </div>
          </div>
        )}

        {lastScanNotice && !scanError && (
          <div className="mt-5 flex items-center justify-between gap-4 pt-4 border-t border-slate-100 text-xs text-slate-600">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>{lastScanNotice}</span>
            </div>
            <button
              type="button"
              onClick={onResetDemo}
              disabled={isResetting}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isResetting ? 'animate-spin' : ''}`} />
              {isResetting ? 'Resetting Board...' : 'Reset Demo Board'}
            </button>
          </div>
        )}
      </section>

      {/* Section 2: Unboxed Fleet Summary Metrics */}
      <section
        aria-label="Fleet security summary"
        className="bg-white border border-slate-200 rounded-lg grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200"
      >
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Discovered Devices</p>
          <p className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {devices.length}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Subnet <span className="font-mono text-slate-700">{configuredSubnet}</span>
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Open Confirmed CVEs</p>
          <p
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              totalConfirmedCves > 0 ? 'text-red-700' : 'text-emerald-700'
            }`}
          >
            {totalConfirmedCves}
          </p>
          <p className="mt-1 text-xs text-slate-500">Matched against local CVE records</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Average Device Score</p>
          <p className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {avgScore}
            <span className="text-sm font-normal text-slate-400"> / 100</span>
          </p>
          <p className="mt-1 text-xs text-slate-500">Deterministic formula, zero AI scoring</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Low Coverage Warnings</p>
          <p
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              lowCoverageCount > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {lowCoverageCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Devices with unknown firmware banners</p>
        </div>
      </section>

      {/* Section 3: Primary Demo Workflow Spotlight (Detect -> Explain -> Fix -> Verify) */}
      {demoBoard && (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-100">
            <div>
              <p className="text-xs font-medium text-blue-700">Primary Hardware Demo Node</p>
              <h2 className="mt-0.5 text-lg font-semibold text-slate-900">
                {demoBoard.name}{' '}
                <span className="font-mono text-sm font-normal text-slate-500">
                  ({demoBoard.ip})
                </span>
              </h2>
            </div>

            <button
              type="button"
              onClick={() => onSelectDevice(demoBoard.id)}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Device Inspector
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          <div className="mt-5 grid grid-cols-1 md:grid-cols-4 gap-6">
            <div>
              <p className="text-xs font-semibold text-slate-900">01. Detect</p>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">
                Discovered via ARP & HTTP banner{' '}
                <span className="font-mono text-slate-800">fw {demoBoard.firmware ?? 'unknown'}</span>{' '}
                with {demoBoard.confirmed_count} open confirmed CVE
                {demoBoard.confirmed_count === 1 ? '' : 's'}.
              </p>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-900">02. Explain</p>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">
                Send only verified findings to the AI advisor for plain-language risk context and
                JSON action candidates.
              </p>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-900">03. Fix</p>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">
                Deterministic 5-rule validator vets every suggestion before you click Approve to
                publish via MQTT.
              </p>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-900">04. Verify</p>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">
                Board acknowledges state on{' '}
                <span className="font-mono text-slate-800">sentinelx/{demoBoard.id}/state</span>{' '}
                and triggers automatic re-scan.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Section 4: High-Density Discovered Devices Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Discovered Local Devices</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Score, severity, evidence confidence, and scan coverage are reported independently.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by IP, MAC, firmware..."
                className="pl-8 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-md text-slate-900 w-52 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:bg-white"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              {(
                [
                  ['all', 'All'],
                  ['vulnerable', 'Confirmed CVEs'],
                  ['unverified', 'Low Coverage'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setStatusFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    statusFilter === key
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 px-5">Device & Vendor</th>
                <th className="py-3 px-4">IP / MAC</th>
                <th className="py-3 px-4">Firmware</th>
                <th className="py-3 px-4 text-right">Score</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4 text-right">Confidence</th>
                <th className="py-3 px-4 text-right">Coverage</th>
                <th className="py-3 px-4">Findings</th>
                <th className="py-3 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filteredDevices.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-10 px-5 text-center text-sm text-slate-500">
                    No devices match your current filter. Run a subnet scan or clear the search
                    query.
                  </td>
                </tr>
              ) : (
                filteredDevices.map((device) => {
                  const isLowCoverage =
                    device.latest_coverage !== null && device.latest_coverage < 70;
                  return (
                    <tr
                      key={device.id}
                      onClick={() => onSelectDevice(device.id)}
                      className="hover:bg-slate-50/90 transition-colors cursor-pointer"
                    >
                      <td className="py-3.5 px-5">
                        <div className="font-medium text-slate-900">{device.name}</div>
                        <div className="text-xs text-slate-500">
                          {device.vendor} · {device.type}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs tabular-nums">
                        <div className="text-slate-900">{device.ip}</div>
                        <div className="text-slate-500">{device.mac}</div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs tabular-nums">
                        {device.firmware ? (
                          <span className="text-slate-900">{device.firmware}</span>
                        ) : (
                          <span className="text-amber-700 font-sans font-medium">Unknown</span>
                        )}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums">
                        <span
                          className={`text-sm font-semibold ${scoreColorClass(
                            device.latest_score,
                            device.latest_coverage
                          )}`}
                        >
                          {device.latest_score ?? '—'}
                        </span>
                        <span className="text-xs text-slate-400">/100</span>
                        {isLowCoverage && (
                          <div className="text-[11px] font-sans text-amber-700 flex items-center justify-end gap-1 mt-0.5">
                            <AlertTriangle className="w-3 h-3" />
                            Incomplete
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 text-xs">
                        <span className={severityTextClass(device.latest_severity)}>
                          {device.latest_severity ?? 'Unscanned'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-700">
                        {device.confidence}%
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums">
                        <span className={isLowCoverage ? 'text-amber-700 font-semibold' : 'text-slate-700'}>
                          {device.latest_coverage ?? 0}%
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 tabular-nums">
                        {device.confirmed_count > 0 ? (
                          <span className="text-red-700 font-medium">
                            {device.confirmed_count} confirmed
                          </span>
                        ) : (
                          <span className="text-emerald-700 font-medium">0 confirmed</span>
                        )}
                        <span className="text-slate-400"> · </span>
                        <span>{device.observation_count} obs</span>
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectDevice(device.id);
                          }}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900 whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          Inspect
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
