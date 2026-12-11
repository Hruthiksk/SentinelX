import fs from 'fs';
import path from 'path';
import type {
  AdviceResponse,
  DeviceRecord,
  FindingRecord,
  MqttMessage,
  ScanRecord,
} from '../src/types.ts';

export interface SentinelDatabase {
  configured_subnet: string;
  devices: Record<string, DeviceRecord>;
  scans: ScanRecord[];
  findings: FindingRecord[];
  mqtt_messages: MqttMessage[];
  advice_by_device: Record<string, AdviceResponse>;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'sentinelx-store.json');

function createEmptyDb(): SentinelDatabase {
  return {
    configured_subnet: '192.168.43.0/24',
    devices: {},
    scans: [],
    findings: [],
    mqtt_messages: [],
    advice_by_device: {},
  };
}

let dbCache: SentinelDatabase | null = null;

export function loadDb(): SentinelDatabase {
  if (dbCache) return dbCache;
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as SentinelDatabase;
      if (parsed && typeof parsed === 'object' && parsed.devices && Array.isArray(parsed.scans)) {
        dbCache = parsed;
        return dbCache;
      }
    }
  } catch {
    // Fall through to clean state if file is unreadable
  }
  dbCache = createEmptyDb();
  return dbCache;
}

export function saveDb(db: SentinelDatabase): void {
  dbCache = db;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf-8');
    fs.renameSync(tmpFile, DB_FILE);
  } catch (err) {
    console.error('Failed to persist SentinelX local store:', err);
  }
}

export function resetDb(): SentinelDatabase {
  const fresh = createEmptyDb();
  saveDb(fresh);
  return fresh;
}

export function appendMqttMessage(db: SentinelDatabase, msg: MqttMessage): void {
  db.mqtt_messages.unshift(msg);
  if (db.mqtt_messages.length > 60) {
    db.mqtt_messages = db.mqtt_messages.slice(0, 60);
  }
}

export function getLatestScanForDevice(db: SentinelDatabase, deviceId: string): ScanRecord | null {
  const scans = db.scans
    .filter((s) => s.device_id === deviceId)
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return scans[0] ?? null;
}

export function getFindingsForScan(db: SentinelDatabase, scanId: string): FindingRecord[] {
  return db.findings.filter((f) => f.scan_id === scanId);
}

export function getLatestFindingsForDevice(db: SentinelDatabase, deviceId: string): FindingRecord[] {
  const latestScan = getLatestScanForDevice(db, deviceId);
  if (!latestScan) return [];
  return getFindingsForScan(db, latestScan.id);
}
