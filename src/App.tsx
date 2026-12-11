import React, { useEffect, useState } from 'react';
import {
  Cpu,
  LayoutGrid,
  Menu,
  Radar,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { fetchDevices, resetDemoEnvironment, triggerSubnetScan } from './api';
import { DeviceInspectorView } from './components/DeviceInspectorView';
import { HardwareMqttView } from './components/HardwareMqttView';
import { OverviewView } from './components/OverviewView';
import { SafetyValidatorView } from './components/SafetyValidatorView';
import type { DeviceRecord } from './types';

type WorkspaceSection = 'overview' | 'inspector' | 'safety' | 'hardware';

const NAV_ITEMS: Array<{
  id: WorkspaceSection;
  label: string;
  icon: React.FC<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Fleet Overview', icon: LayoutGrid },
  { id: 'inspector', label: 'Device Inspector', icon: SlidersHorizontal },
  { id: 'safety', label: 'Safety Validator', icon: ShieldCheck },
  { id: 'hardware', label: 'Hardware & MQTT', icon: Cpu },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<WorkspaceSection>('overview');
  const [configuredSubnet, setConfiguredSubnet] = useState('192.168.43.0/24');
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>('cam1');

  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [isResetting, setIsResetting] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScanNotice, setLastScanNotice] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const loadDevices = async () => {
    try {
      const data = await fetchDevices();
      setConfiguredSubnet(data.configured_subnet);
      setDevices(data.devices);
      if (data.devices.length > 0 && !data.devices.some((d) => d.id === selectedDeviceId)) {
        setSelectedDeviceId(data.devices[0].id);
      }
    } catch (err) {
      console.error('Failed to load devices:', err);
    } finally {
      setIsInitialLoading(false);
    }
  };

  useEffect(() => {
    void loadDevices();
  }, []);

  const handleRunScan = async (subnet: string) => {
    setIsScanning(true);
    setScanError(null);
    try {
      const result = await triggerSubnetScan(subnet);
      setConfiguredSubnet(result.subnet);
      setDevices(result.devices);
      setLastScanNotice(
        `Scanned ${result.subnet} at ${new Date(result.scanned_at).toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        })} — discovered ${result.devices.length} local IoT devices.`
      );
      if (result.devices.length > 0 && !result.devices.some((d) => d.id === selectedDeviceId)) {
        setSelectedDeviceId(result.devices[0].id);
      }
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Subnet scan failed.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleResetDemo = async () => {
    setIsResetting(true);
    setScanError(null);
    try {
      const result = await resetDemoEnvironment();
      setConfiguredSubnet(result.subnet);
      setDevices(result.devices);
      setLastScanNotice(result.message);
      setSelectedDeviceId('cam1');
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Failed to reset demo board.');
    } finally {
      setIsResetting(false);
    }
  };

  const handleInspectDevice = (deviceId: string) => {
    setSelectedDeviceId(deviceId);
    setActiveSection('inspector');
  };

  const selectedDevice = devices.find((d) => d.id === selectedDeviceId);

  const breadcrumbLabel = (() => {
    switch (activeSection) {
      case 'overview':
        return 'Fleet Overview';
      case 'inspector':
        return selectedDevice ? `Device Inspector / ${selectedDevice.name}` : 'Device Inspector';
      case 'safety':
        return 'Safety Validator';
      case 'hardware':
        return 'Hardware & MQTT';
    }
  })();

  const renderNavLinks = (closeOnSelect = false) => (
    <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Workspace navigation">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const isActive = activeSection === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              setActiveSection(item.id);
              if (closeOnSelect) setMobileNavOpen(false);
            }}
            className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              isActive
                ? 'bg-slate-900 text-white'
                : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
            }`}
          >
            <Icon className="w-4 h-4 shrink-0" />
            <span>{item.label}</span>
          </button>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-[#0F172A]">
      {/* Desktop Left Sidebar (248px) */}
      <aside className="hidden lg:flex lg:flex-col lg:w-62 lg:shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <button
            type="button"
            onClick={() => setActiveSection('overview')}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
          >
            SentinelX
          </button>
        </div>

        {renderNavLinks()}

        <div className="p-5 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Detect · Explain · Fix · Verify</p>
          <p>Team Matrix Infinity</p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-64 max-w-[80vw] bg-white h-full flex flex-col border-r border-slate-200 z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200">
              <span className="text-lg font-bold tracking-tight text-slate-900">SentinelX</span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="p-2 text-slate-600 hover:text-slate-900 rounded-md cursor-pointer"
                aria-label="Close navigation menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {renderNavLinks(true)}
          </aside>
        </div>
      )}

      {/* Main Workspace Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Contextual Breadcrumb Left + 1 Primary Action Right */}
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-6 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-md cursor-pointer"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 whitespace-nowrap shrink-0">SentinelX</span>
              <span className="text-slate-300" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-slate-900 truncate">{breadcrumbLabel}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void handleRunScan(configuredSubnet)}
            disabled={isScanning}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Radar className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
            {isScanning ? 'Scanning...' : 'Run Subnet Scan'}
          </button>
        </header>

        {/* Main Content Viewport */}
        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-8 py-8">
          {isInitialLoading ? (
            <div className="space-y-6">
              <div className="h-32 bg-white border border-slate-200 rounded-lg animate-pulse" />
              <div className="h-24 bg-white border border-slate-200 rounded-lg animate-pulse" />
              <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
            </div>
          ) : activeSection === 'overview' ? (
            <OverviewView
              configuredSubnet={configuredSubnet}
              devices={devices}
              isScanning={isScanning}
              scanError={scanError}
              lastScanNotice={lastScanNotice}
              onRunScan={handleRunScan}
              onSelectDevice={handleInspectDevice}
              onResetDemo={handleResetDemo}
              isResetting={isResetting}
            />
          ) : activeSection === 'inspector' ? (
            <DeviceInspectorView
              devices={devices}
              selectedDeviceId={selectedDeviceId}
              onSelectDevice={setSelectedDeviceId}
              onDeviceUpdated={loadDevices}
            />
          ) : activeSection === 'safety' ? (
            <SafetyValidatorView devices={devices} />
          ) : (
            <HardwareMqttView onResetDemo={handleResetDemo} isResetting={isResetting} />
          )}
        </main>
      </div>
    </div>
  );
}
