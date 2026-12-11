import React, { useEffect, useState } from 'react';
import { Cpu, Radio, RefreshCw } from 'lucide-react';
import { fetchMqttMessages } from '../api';
import type { DeviceTelemetry, MqttMessage } from '../types';

const BOARD_IMAGE_URL = '/src/assets/images/esp32_iot_board_1797003235532.jpg';

interface HardwareMqttViewProps {
  onResetDemo: () => Promise<void>;
  isResetting: boolean;
}

interface HardwareNodeSummary {
  id: string;
  name: string;
  product: string | null;
  firmware: string | null;
  supports_mqtt: boolean;
  is_demo_board: boolean;
  http_banner: string;
  telemetry?: DeviceTelemetry;
}

export const HardwareMqttView: React.FC<HardwareMqttViewProps> = ({
  onResetDemo,
  isResetting,
}) => {
  const [broker, setBroker] = useState('');
  const [nodes, setNodes] = useState<HardwareNodeSummary[]>([]);
  const [messages, setMessages] = useState<MqttMessage[]>([]);
  const [topicFilter, setTopicFilter] = useState<'all' | 'telemetry' | 'command' | 'state'>('all');
  const [imageError, setImageError] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const loadBrokerState = async () => {
    setIsRefreshing(true);
    try {
      const res = await fetchMqttMessages();
      setBroker(res.broker);
      setNodes(res.nodes);
      setMessages(res.messages);
    } finally {
      setIsRefreshing(false);
    }
  };

  useEffect(() => {
    void loadBrokerState();
  }, []);

  const handleReset = async () => {
    await onResetDemo();
    await loadBrokerState();
  };

  const demoBoard = nodes.find((n) => n.is_demo_board) ?? nodes[0];

  const filteredMessages = messages.filter((m) => {
    if (topicFilter === 'all') return true;
    return m.topic.endsWith(`/${topicFilter}`);
  });

  return (
    <div className="space-y-8">
      {/* Header & Hardware Demo Board Showcase */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-6 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
              Hardware & Mosquitto MQTT Interface
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Live hardware-software contract over local Wi-Fi hotspot: telemetry, controller
              commands, state acknowledgements, and HTTP version banner.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void loadBrokerState()}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              Refresh Broker
            </button>
            <button
              type="button"
              onClick={() => void handleReset()}
              disabled={isResetting}
              className="px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isResetting ? 'Restoring...' : 'Reset Demo Board'}
            </button>
          </div>
        </div>

        {/* 2-Column Balanced Hardware Visual + Live Board Telemetry */}
        <div className="grid grid-cols-1 lg:grid-cols-12 items-stretch">
          <div className="lg:col-span-5 bg-slate-100 border-b lg:border-b-0 lg:border-r border-slate-200 min-h-[260px] flex items-center justify-center overflow-hidden">
            {!imageError ? (
              <img
                src={BOARD_IMAGE_URL}
                alt="ESP32-S3 IoT camera and temperature sensor development board on laboratory breadboard"
                referrerPolicy="no-referrer"
                onError={() => setImageError(true)}
                className="w-full h-full object-cover"
              />
            ) : (
              <div className="p-8 text-center space-y-2 text-slate-600">
                <Cpu className="w-8 h-8 mx-auto text-slate-400" />
                <p className="text-sm font-medium text-slate-800">SentinelCam ESP32-S3 Board</p>
                <p className="text-xs text-slate-500">ESP32 + Camera + DHT11 Telemetry Node</p>
              </div>
            )}
          </div>

          <div className="lg:col-span-7 p-6 flex flex-col justify-between gap-6">
            {demoBoard ? (
              <>
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-xs font-medium text-blue-700">Primary Target Hardware</p>
                      <h2 className="text-lg font-semibold text-slate-900">{demoBoard.name}</h2>
                    </div>
                    <span className="text-xs font-mono text-slate-600">{broker}</span>
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-4 border-y border-slate-100 font-mono tabular-nums">
                    <div>
                      <div className="text-[11px] font-sans text-slate-500">Firmware</div>
                      <div className="mt-0.5 text-sm font-semibold text-slate-900">
                        {demoBoard.firmware ?? 'unknown'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] font-sans text-slate-500">Sensor Temp</div>
                      <div className="mt-0.5 text-sm font-semibold text-slate-900">
                        {demoBoard.telemetry ? `${demoBoard.telemetry.temp}°C` : '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] font-sans text-slate-500">Default Login</div>
                      <div
                        className={`mt-0.5 text-sm font-semibold font-sans ${
                          demoBoard.telemetry?.default_login ? 'text-red-700' : 'text-emerald-700'
                        }`}
                      >
                        {demoBoard.telemetry?.default_login ? 'Enabled' : 'Disabled'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] font-sans text-slate-500">Telnet TCP/23</div>
                      <div
                        className={`mt-0.5 text-sm font-semibold font-sans ${
                          demoBoard.telemetry?.telnet_open ? 'text-amber-700' : 'text-emerald-700'
                        }`}
                      >
                        {demoBoard.telemetry?.telnet_open ? 'Open' : 'Closed'}
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2 text-xs">
                    <div>
                      <span className="font-medium text-slate-700">HTTP Version Banner (Port 80):</span>
                      <div className="mt-1 p-2.5 rounded bg-slate-50 border border-slate-200 font-mono text-slate-800 break-all">
                        {demoBoard.http_banner}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono text-slate-600 pt-2">
                  <div>
                    <div className="font-sans text-[11px] text-slate-500">Telemetry Topic</div>
                    <div className="text-slate-900 truncate">sentinelx/{demoBoard.id}/telemetry</div>
                  </div>
                  <div>
                    <div className="font-sans text-[11px] text-slate-500">Command Topic</div>
                    <div className="text-slate-900 truncate">sentinelx/{demoBoard.id}/command</div>
                  </div>
                  <div>
                    <div className="font-sans text-[11px] text-slate-500">Ack / State Topic</div>
                    <div className="text-slate-900 truncate">sentinelx/{demoBoard.id}/state</div>
                  </div>
                </div>
              </>
            ) : (
              <div className="text-sm text-slate-500">Loading hardware state...</div>
            )}
          </div>
        </div>
      </section>

      {/* MQTT Topic Message Feed */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-slate-600" />
            <div>
              <h2 className="text-base font-semibold text-slate-900">MQTT Topic Traffic</h2>
              <p className="text-xs text-slate-500">
                Verified controller commands, board acknowledgements, and sensor telemetry frames.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {(
              [
                ['all', 'All Topics'],
                ['command', 'Commands'],
                ['state', 'State Acks'],
                ['telemetry', 'Telemetry'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setTopicFilter(key)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  topicFilter === key
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 font-medium">
                <th className="py-3 px-5">Time</th>
                <th className="py-3 px-4">Direction</th>
                <th className="py-3 px-4">Topic</th>
                <th className="py-3 px-5">JSON Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {filteredMessages.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 px-5 text-center font-sans text-slate-500">
                    No MQTT frames matching this topic filter yet. Approve a fix or run a scan to
                    record new messages.
                  </td>
                </tr>
              ) : (
                filteredMessages.map((msg) => (
                  <tr key={msg.id} className="hover:bg-slate-50/70 align-top">
                    <td className="py-3 px-5 tabular-nums text-slate-500 whitespace-nowrap">
                      {new Date(msg.timestamp).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </td>
                    <td className="py-3 px-4 font-sans whitespace-nowrap">
                      <span
                        className={
                          msg.direction === 'controller_to_device'
                            ? 'text-blue-700 font-medium'
                            : msg.direction === 'device_ack'
                            ? 'text-emerald-700 font-medium'
                            : 'text-slate-600'
                        }
                      >
                        {msg.direction === 'controller_to_device'
                          ? 'Controller → Device'
                          : msg.direction === 'device_ack'
                          ? 'Device Ack → Backend'
                          : 'Device → Broker'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-900 whitespace-nowrap">{msg.topic}</td>
                    <td className="py-3 px-5 text-slate-700 break-all">
                      {JSON.stringify(msg.payload)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
