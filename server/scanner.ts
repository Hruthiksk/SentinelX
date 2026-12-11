import fs from 'fs';
import path from 'path';
import type {
  DeviceRecord,
  FindingRecord,
  ScanRecord,
  Severity,
} from '../src/types.ts';
import {
  buildTelemetry,
  getHardwareNodes,
  getHttpBanner,
  getOpenPorts,
  resolveIpForSubnet,
  type SimulatedHardwareNode,
} from './fakeBoard.ts';
import { calculateDeterministicRisk } from './riskEngine.ts';
import { sanitizeUntrustedBanner } from './subnetValidator.ts';
import {
  appendMqttMessage,
  getLatestFindingsForDevice,
  loadDb,
  saveDb,
} from './db.ts';

interface CveRecord {
  cve_id: string;
  product: string;
  vendor: string;
  affected_lt?: string;
  fixed_version?: string;
  config_flag?: 'default_login' | 'mqtt_cleartext';
  severity: Exclude<Severity, 'Minimal'>;
  title: string;
  description: string;
  dedup_group: string;
  recommended_action: string;
  recommended_value: string;
}

const CVE_PATH = path.resolve(process.cwd(), 'server', 'cves.json');

function loadCves(): CveRecord[] {
  const raw = fs.readFileSync(CVE_PATH, 'utf-8');
  return JSON.parse(raw) as CveRecord[];
}

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function scanSingleNode(
  node: SimulatedHardwareNode,
  subnet: string,
  status: 'completed' | 'verification_rescan',
  triggerNote: string
): { device: DeviceRecord; scan: ScanRecord; findings: FindingRecord[] } {
  const db = loadDb();
  const cves = loadCves();
  const now = new Date().toISOString();
  const scanId = `scan-${node.id}-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

  const ip = resolveIpForSubnet(subnet, node.hostOctet);
  const sanitizedBanner = sanitizeUntrustedBanner(getHttpBanner(node));
  const openPorts = getOpenPorts(node).map((p) => ({
    ...p,
    banner: sanitizeUntrustedBanner(p.banner),
  }));
  const telemetry = buildTelemetry(node);

  // Record a live telemetry frame on MQTT broker if device supports MQTT
  if (telemetry) {
    appendMqttMessage(db, {
      id: `mqtt-tel-${Date.now()}-${node.id}`,
      timestamp: now,
      direction: 'device_to_broker',
      topic: `sentinelx/${node.id}/telemetry`,
      payload: {
        device_id: telemetry.device_id,
        fw: telemetry.fw,
        temp: telemetry.temp,
        default_login: telemetry.default_login,
      },
    });
  }

  // Carry forward previously seen CVEs that are now resolved so before-and-after shows resolved evidence
  const priorFindings = getLatestFindingsForDevice(db, node.id);
  const findings: FindingRecord[] = [];

  // 1. Deterministic CVE matching against local cves.json (FR-5)
  for (const cve of cves) {
    if (!node.product || cve.product !== node.product) continue;

    if (cve.affected_lt && node.firmware) {
      const isVulnerable = compareSemver(node.firmware, cve.affected_lt) < 0;
      const wasPreviouslyFound = priorFindings.some((pf) => pf.cve_id === cve.cve_id);

      if (isVulnerable) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `HTTP banner reported "${node.product}/${node.firmware}". Local CVE index marks versions < ${cve.affected_lt} vulnerable (${cve.cve_id}).`,
          cve_id: cve.cve_id,
          affected_range: `< ${cve.affected_lt}`,
          detected_value: `fw ${node.firmware}`,
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: false,
          remediation_hint: {
            action: cve.recommended_action,
            value: cve.recommended_value,
          },
        });
      } else if (wasPreviouslyFound) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `Verified patched: HTTP banner now reports "${node.product}/${node.firmware}", meeting fixed release >= ${cve.fixed_version ?? cve.affected_lt}.`,
          cve_id: cve.cve_id,
          affected_range: `< ${cve.affected_lt}`,
          detected_value: `fw ${node.firmware}`,
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: true,
        });
      }
    }

    if (cve.config_flag === 'default_login') {
      const wasPreviouslyFound = priorFindings.some((pf) => pf.cve_id === cve.cve_id);
      if (node.default_login) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `HTTP management header and telemetry confirm "default_login=true" (factory admin:admin credentials active).`,
          cve_id: cve.cve_id,
          affected_range: 'default_login == true',
          detected_value: 'default_login: enabled',
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: false,
          remediation_hint: {
            action: cve.recommended_action,
            value: cve.recommended_value,
          },
        });
      } else if (wasPreviouslyFound) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `Verified remediated: HTTP banner reports "auth=hardened" and device state confirms default credentials are disabled.`,
          cve_id: cve.cve_id,
          affected_range: 'default_login == true',
          detected_value: 'default_login: disabled',
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: true,
        });
      }
    }

    if (cve.config_flag === 'mqtt_cleartext') {
      const wasPreviouslyFound = priorFindings.some((pf) => pf.cve_id === cve.cve_id);
      if (!node.mqtt_tls) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `Port 1883 open with banner "MQTT 3.1.1 Cleartext Broker Link" (mqtt=cleartext). Related to ${node.product} firmware group.`,
          cve_id: cve.cve_id,
          affected_range: 'mqtt_tls == false',
          detected_value: 'TCP/1883 cleartext',
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: false,
          remediation_hint: {
            action: cve.recommended_action,
            value: cve.recommended_value,
          },
        });
      } else if (wasPreviouslyFound) {
        findings.push({
          id: `f-${scanId}-${cve.cve_id}`,
          scan_id: scanId,
          device_id: node.id,
          title: cve.title,
          severity: cve.severity,
          evidence: `Verified encrypted: MQTT broker session upgraded to TLS 1.3 on port 8883.`,
          cve_id: cve.cve_id,
          affected_range: 'mqtt_tls == false',
          detected_value: 'TCP/8883 TLS 1.3',
          kind: 'confirmed',
          dedup_group: cve.dedup_group,
          resolved: true,
        });
      }
    }
  }

  // 2. Observations (FR-6: An open port alone is never reported as a confirmed CVE)
  const hadTelnetObs = priorFindings.some((pf) => pf.dedup_group === 'obs-telnet-23');
  if (node.telnet_open) {
    findings.push({
      id: `f-${scanId}-obs-telnet`,
      scan_id: scanId,
      device_id: node.id,
      title: 'Unencrypted Telnet Debug Port Exposed (TCP/23)',
      severity: 'Low',
      evidence: `Nmap service probe found TCP port 23 open ("ESP32 Debug Console"). Reported as an observation rather than a CVE.`,
      cve_id: null,
      affected_range: null,
      detected_value: 'TCP/23 open',
      kind: 'observation',
      dedup_group: 'obs-telnet-23',
      resolved: false,
      remediation_hint: {
        action: 'close_port',
        value: '23',
      },
    });
  } else if (hadTelnetObs) {
    findings.push({
      id: `f-${scanId}-obs-telnet`,
      scan_id: scanId,
      device_id: node.id,
      title: 'Unencrypted Telnet Debug Port Exposed (TCP/23)',
      severity: 'Low',
      evidence: `Verified closed: TCP port 23 no longer responds to Nmap SYN probe.`,
      cve_id: null,
      affected_range: null,
      detected_value: 'TCP/23 closed',
      kind: 'observation',
      dedup_group: 'obs-telnet-23',
      resolved: true,
    });
  }

  if (!node.firmware) {
    findings.push({
      id: `f-${scanId}-obs-banner`,
      scan_id: scanId,
      device_id: node.id,
      title: 'Suppressed Firmware Banner & Proprietary Port (TCP/6668)',
      severity: 'Low',
      evidence: `HTTP port 80 returned generic "${sanitizedBanner}" and TCP/6668 uses an unrecognized binary protocol. Unable to match against CVE ranges.`,
      cve_id: null,
      affected_range: null,
      detected_value: 'Firmware unknown',
      kind: 'observation',
      dedup_group: 'obs-unknown-fw',
      resolved: false,
    });
  }

  // 3. Scan coverage & unknown checks (FR-3 & Section 9)
  const unknownChecks: string[] = [];
  let totalChecks = 6;
  let completedChecks = 6;

  if (!node.firmware) {
    unknownChecks.push('Firmware version banner unavailable — CVE version check skipped');
    completedChecks -= 2;
  }
  if (!node.supports_mqtt) {
    unknownChecks.push('MQTT telemetry & configuration interface not detected');
    completedChecks -= 1;
  }
  if (!node.product) {
    unknownChecks.push('Hardware model fingerprint unresolved — default credential check inconclusive');
    completedChecks -= 1;
  }

  const risk = calculateDeterministicRisk({
    findings,
    firmwareKnown: Boolean(node.firmware),
    deviceTypeKnown: Boolean(node.product),
    totalChecks,
    completedChecks,
    unknownChecks,
  });

  const existing = db.devices[node.id];
  const openConfirmed = findings.filter((f) => !f.resolved && f.kind === 'confirmed').length;
  const openObs = findings.filter((f) => !f.resolved && f.kind === 'observation').length;
  const resolvedCount = findings.filter((f) => f.resolved).length;

  const device: DeviceRecord = {
    id: node.id,
    name: node.name,
    ip,
    mac: node.mac,
    vendor: node.vendor,
    type: node.deviceType,
    firmware: node.firmware,
    confidence: risk.confidence,
    first_seen: existing?.first_seen ?? now,
    last_seen: now,
    http_banner: sanitizedBanner,
    open_ports: openPorts,
    latest_score: risk.score,
    latest_severity: risk.severity,
    latest_coverage: risk.coverage,
    unknown_checks: risk.unknown_checks,
    confirmed_count: openConfirmed,
    observation_count: openObs,
    telemetry,
    is_demo_board: node.is_demo_board,
  };

  const scan: ScanRecord = {
    id: scanId,
    device_id: node.id,
    subnet,
    timestamp: now,
    score: risk.score,
    severity: risk.severity,
    confidence: risk.confidence,
    coverage: risk.coverage,
    unknown_checks: risk.unknown_checks,
    status,
    trigger_note: triggerNote,
    firmware_snapshot: node.firmware,
    contributions: risk.contributions,
    findings_summary: {
      confirmed_open: openConfirmed,
      observations_open: openObs,
      resolved: resolvedCount,
    },
  };

  db.configured_subnet = subnet;
  db.devices[node.id] = device;
  db.scans.push(scan);
  db.findings.push(...findings);
  saveDb(db);

  return { device, scan, findings };
}

export function runSubnetDiscoveryScan(subnet: string): {
  subnet: string;
  scanned_at: string;
  devices: DeviceRecord[];
  scans: ScanRecord[];
} {
  const nodes = getHardwareNodes();
  const devices: DeviceRecord[] = [];
  const scans: ScanRecord[] = [];

  for (const node of nodes) {
    const result = scanSingleNode(
      node,
      subnet,
      'completed',
      `ARP + Nmap discovery scan on ${subnet}`
    );
    devices.push(result.device);
    scans.push(result.scan);
  }

  return {
    subnet,
    scanned_at: new Date().toISOString(),
    devices,
    scans,
  };
}
