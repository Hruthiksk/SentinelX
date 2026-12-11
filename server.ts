import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import type { ApprovalResponse, LlmSuggestionRaw } from './src/types.ts';
import {
  appendMqttMessage,
  getFindingsForScan,
  getLatestFindingsForDevice,
  getLatestScanForDevice,
  loadDb,
  resetDb,
  saveDb,
} from './server/db.ts';
import {
  applyControllerCommand,
  buildTelemetry,
  getHardwareNode,
  getHardwareNodes,
  getHttpBanner,
  resetHardwareNodes,
} from './server/fakeBoard.ts';
import {
  ALLOWED_NVIDIA_MODELS,
  generateSecurityAdvice,
  resolveNvidiaModel,
} from './server/nvidiaAdvisor.ts';
import {
  ALLOWED_ACTIONS,
  SAFETY_RULES_SPEC,
  validateSingleSuggestion,
} from './server/safetyValidator.ts';
import { runSubnetDiscoveryScan, scanSingleNode } from './server/scanner.ts';
import { validateAuthorizedSubnet } from './server/subnetValidator.ts';

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  // Ensure initial demo discovery data exists on first boot so the dashboard opens ready to inspect,
  // while still supporting live re-scans and full demo resets at any time.
  const initialDb = loadDb();
  if (Object.keys(initialDb.devices).length === 0) {
    runSubnetDiscoveryScan(initialDb.configured_subnet);
  }

  // POST /api/scan — FR-1, FR-2, FR-4: Run discovery and assessment on the configured local subnet
  app.post('/api/scan', (req, res) => {
    const requestedSubnet = req.body?.subnet ?? loadDb().configured_subnet;
    const validation = validateAuthorizedSubnet(requestedSubnet);

    if (!validation.valid || !validation.normalized) {
      res.status(400).json({
        error: validation.reason ?? 'Subnet rejected by scan policy.',
        policy: 'FR-4 Authorized Private Subnet Only',
      });
      return;
    }

    const result = runSubnetDiscoveryScan(validation.normalized);
    res.json(result);
  });

  // GET /api/devices — List devices with latest score, confidence, coverage, and telemetry
  app.get('/api/devices', (_req, res) => {
    const db = loadDb();
    const devices = Object.values(db.devices).map((dev) => {
      const hwNode = getHardwareNode(dev.id);
      return {
        ...dev,
        telemetry: hwNode ? buildTelemetry(hwNode) : dev.telemetry,
      };
    });

    res.json({
      configured_subnet: db.configured_subnet,
      devices,
    });
  });

  // GET /api/findings/:deviceId — Findings and evidence for a device
  app.get('/api/findings/:deviceId', (req, res) => {
    const { deviceId } = req.params;
    const db = loadDb();
    const device = db.devices[deviceId];

    if (!device) {
      res.status(404).json({ error: `Device "${deviceId}" not found.` });
      return;
    }

    const latestScan = getLatestScanForDevice(db, deviceId);
    const findings = latestScan ? getFindingsForScan(db, latestScan.id) : [];
    const advice = db.advice_by_device[deviceId] ?? null;

    res.json({
      device,
      latest_scan: latestScan,
      findings,
      cached_advice: advice,
    });
  });

  // GET /api/advisor/models — List allowlisted free NVIDIA NIM open models
  app.get('/api/advisor/models', (_req, res) => {
    const defaultModel = resolveNvidiaModel();
    const models = (ALLOWED_NVIDIA_MODELS as readonly string[]).includes(defaultModel)
      ? ALLOWED_NVIDIA_MODELS
      : [defaultModel, ...ALLOWED_NVIDIA_MODELS];
    res.json({
      provider: 'NVIDIA NIM API',
      default_model: defaultModel,
      models,
    });
  });

  // POST /api/advise — FR-9, FR-10, FR-11: Send verified findings to NVIDIA NIM LLM and validate with safety rules
  app.post('/api/advise', async (req, res) => {
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id.trim() : '';
    const requestedModel = typeof req.body?.model === 'string' ? req.body.model.trim() : undefined;
    const db = loadDb();
    const device = db.devices[deviceId];

    if (!device) {
      res.status(404).json({ error: `Device "${deviceId}" not found.` });
      return;
    }

    const findings = getLatestFindingsForDevice(db, deviceId);

    try {
      const advice = await generateSecurityAdvice(device, findings, requestedModel);
      db.advice_by_device[deviceId] = advice;
      saveDb(db);
      res.json(advice);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'Unable to reach the NVIDIA AI advisor service.';
      console.error('NVIDIA advisor error:', err);
      res.status(502).json({
        error: message,
      });
    }
  });

  // POST /api/approve — FR-12, FR-13, FR-14: Re-validate approved action, publish MQTT command, confirm ack, auto re-scan
  app.post('/api/approve', (req, res) => {
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id.trim() : '';
    const action = typeof req.body?.action === 'string' ? req.body.action.trim() : '';
    const value = typeof req.body?.value === 'string' ? req.body.value.trim() : '';
    const cveId = typeof req.body?.cve_id === 'string' ? req.body.cve_id.trim() : null;
    const reason =
      typeof req.body?.reason === 'string' ? req.body.reason.trim() : 'Approved by operator';

    const db = loadDb();
    const device = db.devices[deviceId];
    if (!device) {
      res.status(404).json({ error: `Device "${deviceId}" not found.` });
      return;
    }

    const beforeScan = getLatestScanForDevice(db, deviceId);
    const verifiedFindings = getLatestFindingsForDevice(db, deviceId);

    // Server-side deterministic Safety Validator enforcement before ANY MQTT publish
    const validation = validateSingleSuggestion(
      { action, value, reason, cve_id: cveId },
      verifiedFindings
    );

    if (!validation.allowed) {
      res.status(403).json({
        error: 'Blocked by SentinelX Safety Validator. Command was NOT published to the device.',
        validation,
      });
      return;
    }

    try {
      const { commandMessage, ackMessage, node } = applyControllerCommand(deviceId, action, value);
      appendMqttMessage(db, commandMessage);
      appendMqttMessage(db, ackMessage);
      // Clear stale cached advice so user gets fresh guidance after remediation
      delete db.advice_by_device[deviceId];
      saveDb(db);

      // FR-13: Automatic verification re-scan after device ack
      const rescan = scanSingleNode(
        node,
        db.configured_subnet,
        'verification_rescan',
        `Automatic verification re-scan after approved "${action}=${value}"`
      );

      const responsePayload: ApprovalResponse = {
        device: rescan.device,
        command_sent: {
          topic: commandMessage.topic,
          payload: { action, value },
        },
        device_ack: {
          topic: ackMessage.topic,
          payload: ackMessage.payload,
        },
        before_scan: beforeScan,
        after_scan: rescan.scan,
        score_delta: beforeScan ? rescan.scan.score - beforeScan.score : 0,
        resolved_findings: rescan.findings.filter((f) => f.resolved),
        remaining_findings: rescan.findings.filter((f) => !f.resolved),
      };

      res.json(responsePayload);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Failed to publish MQTT command.';
      res.status(400).json({ error: message });
    }
  });

  // GET /api/history/:deviceId — Past scans for before-and-after comparison (FR-14)
  app.get('/api/history/:deviceId', (req, res) => {
    const { deviceId } = req.params;
    const db = loadDb();
    const device = db.devices[deviceId];

    if (!device) {
      res.status(404).json({ error: `Device "${deviceId}" not found.` });
      return;
    }

    const scans = db.scans
      .filter((s) => s.device_id === deviceId)
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

    const baseline = scans[0] ?? null;
    const latest = scans[scans.length - 1] ?? null;

    res.json({
      device_id: deviceId,
      scans,
      baseline_scan: baseline,
      latest_scan: latest,
      total_score_delta: baseline && latest ? latest.score - baseline.score : 0,
    });
  });

  // GET /api/safety/spec — Safety rules and allowlist spec
  app.get('/api/safety/spec', (_req, res) => {
    res.json({
      rules: SAFETY_RULES_SPEC,
      allowed_actions: ALLOWED_ACTIONS,
    });
  });

  // POST /api/validate-test — Demo Step 7: Test arbitrary or unsafe suggestions against Safety Validator
  app.post('/api/validate-test', (req, res) => {
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id : 'cam1';
    const rawSuggestion: LlmSuggestionRaw = {
      action: typeof req.body?.action === 'string' ? req.body.action : '',
      value: typeof req.body?.value === 'string' ? req.body.value : String(req.body?.value ?? ''),
      reason:
        typeof req.body?.reason === 'string'
          ? req.body.reason
          : 'Submitted via Safety Gate Test Bench',
      cve_id: typeof req.body?.cve_id === 'string' ? req.body.cve_id : null,
    };

    const db = loadDb();
    const verifiedFindings = getLatestFindingsForDevice(db, deviceId);
    const result = validateSingleSuggestion(rawSuggestion, verifiedFindings);

    res.json({
      device_id: deviceId,
      verified_active_cves: verifiedFindings
        .filter((f) => !f.resolved && f.cve_id)
        .map((f) => f.cve_id),
      result,
    });
  });

  // GET /api/mqtt/messages — Live hardware-software MQTT topic log & board state
  app.get('/api/mqtt/messages', (_req, res) => {
    const db = loadDb();
    const nodes = getHardwareNodes().map((node) => ({
      id: node.id,
      name: node.name,
      product: node.product,
      firmware: node.firmware,
      supports_mqtt: node.supports_mqtt,
      is_demo_board: node.is_demo_board,
      http_banner: getHttpBanner(node),
      telemetry: buildTelemetry(node),
    }));

    res.json({
      broker: 'mosquitto://192.168.43.1:1883 (local hotspot simulator)',
      nodes,
      messages: db.mqtt_messages.slice(0, 40),
    });
  });

  // POST /api/demo/reset — Restore deliberate demo weaknesses on hardware board and re-run baseline scan
  app.post('/api/demo/reset', (_req, res) => {
    resetHardwareNodes();
    const freshDb = resetDb();
    const scanResult = runSubnetDiscoveryScan(freshDb.configured_subnet);
    res.json({
      message: 'Demo hardware board restored to vulnerable baseline (fw 1.0.2, default login enabled) and rescanned.',
      ...scanResult,
    });
  });

  // Dev vs Production frontend serving
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexPath = path.join(distPath, 'index.html');
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Build output not found. Run npm run build.');
      }
    });
  }

  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelX server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
