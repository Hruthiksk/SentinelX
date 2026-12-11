import type { DeviceTelemetry, MqttMessage, OpenPort } from '../src/types.ts';

export interface SimulatedHardwareNode {
  id: string;
  name: string;
  hostOctet: number;
  mac: string;
  vendor: string;
  product: string | null;
  deviceType: string;
  firmware: string | null;
  default_login: boolean;
  telnet_open: boolean;
  mqtt_tls: boolean;
  supports_mqtt: boolean;
  base_temp: number;
  humidity?: number;
  boot_time_ms: number;
  is_demo_board: boolean;
}

function createInitialNodes(): SimulatedHardwareNode[] {
  const now = Date.now();
  return [
    {
      id: 'cam1',
      name: 'SentinelCam ESP32-S3',
      hostOctet: 104,
      mac: '24:6F:28:A1:4C:90',
      vendor: 'Espressif / Matrix Hardware',
      product: 'SentinelCam-ESP32',
      deviceType: 'IP Camera & Sensor Node',
      firmware: '1.0.2',
      default_login: true,
      telnet_open: true,
      mqtt_tls: false,
      supports_mqtt: true,
      base_temp: 31.4,
      humidity: 48,
      boot_time_ms: now - 1000 * 60 * 42,
      is_demo_board: true,
    },
    {
      id: 'env-hub2',
      name: 'EnvHub Telemetry Node',
      hostOctet: 112,
      mac: 'A4:CF:12:7B:09:E2',
      vendor: 'Espressif Systems',
      product: 'EnvHub-ESP8266',
      deviceType: 'Environmental Sensor Hub',
      firmware: '2.1.0',
      default_login: false,
      telnet_open: false,
      mqtt_tls: false,
      supports_mqtt: true,
      base_temp: 24.8,
      humidity: 54,
      boot_time_ms: now - 1000 * 60 * 185,
      is_demo_board: false,
    },
    {
      id: 'plug-03',
      name: 'Smart Outlet (Unidentified)',
      hostOctet: 128,
      mac: '68:C6:3A:44:91:0F',
      vendor: 'Generic OEM',
      product: null,
      deviceType: 'Unknown IoT Device',
      firmware: null,
      default_login: false,
      telnet_open: false,
      mqtt_tls: false,
      supports_mqtt: false,
      base_temp: 28.0,
      boot_time_ms: now - 1000 * 60 * 320,
      is_demo_board: false,
    },
  ];
}

let hardwareNodes: SimulatedHardwareNode[] = createInitialNodes();

export function resetHardwareNodes(): SimulatedHardwareNode[] {
  hardwareNodes = createInitialNodes();
  return hardwareNodes;
}

export function getHardwareNodes(): SimulatedHardwareNode[] {
  return hardwareNodes;
}

export function getHardwareNode(deviceId: string): SimulatedHardwareNode | undefined {
  return hardwareNodes.find((n) => n.id === deviceId);
}

export function resolveIpForSubnet(subnet: string, hostOctet: number): string {
  const prefixParts = subnet.split('/')[0].split('.');
  return `${prefixParts[0]}.${prefixParts[1]}.${prefixParts[2]}.${hostOctet}`;
}

export function getHttpBanner(node: SimulatedHardwareNode): string {
  if (!node.product || !node.firmware) {
    return 'Server: httpd (banner suppressed)';
  }
  const authTag = node.default_login ? 'auth=default' : 'auth=hardened';
  const tlsTag = node.mqtt_tls ? 'mqtt=tls' : 'mqtt=cleartext';
  return `Server: ${node.product}/${node.firmware} (lwIP/2.1.2; ${authTag}; ${tlsTag})`;
}

export function getOpenPorts(node: SimulatedHardwareNode): OpenPort[] {
  const ports: OpenPort[] = [];

  if (node.id === 'cam1') {
    ports.push({
      port: 80,
      protocol: 'tcp',
      service: 'http',
      banner: getHttpBanner(node),
    });
    ports.push({
      port: 1883,
      protocol: 'tcp',
      service: node.mqtt_tls ? 'mqtts' : 'mqtt',
      banner: node.mqtt_tls ? 'Mosquitto Client TLSv1.3' : 'MQTT 3.1.1 Telemetry Client',
    });
    if (node.telnet_open) {
      ports.push({
        port: 23,
        protocol: 'tcp',
        service: 'telnet',
        banner: 'ESP32 Debug Console (unencrypted)',
      });
    }
  } else if (node.id === 'env-hub2') {
    ports.push({
      port: 80,
      protocol: 'tcp',
      service: 'http',
      banner: getHttpBanner(node),
    });
    ports.push({
      port: node.mqtt_tls ? 8883 : 1883,
      protocol: 'tcp',
      service: node.mqtt_tls ? 'mqtts' : 'mqtt',
      banner: node.mqtt_tls ? 'MQTT over TLS 1.3' : 'MQTT 3.1.1 Cleartext Broker Link',
    });
  } else {
    ports.push({
      port: 80,
      protocol: 'tcp',
      service: 'http',
      banner: 'Server: httpd (banner suppressed)',
    });
    ports.push({
      port: 6668,
      protocol: 'tcp',
      service: 'unknown',
      banner: 'Binary proprietary protocol (no banner)',
    });
  }

  return ports;
}

export function buildTelemetry(node: SimulatedHardwareNode): DeviceTelemetry | undefined {
  if (!node.supports_mqtt) return undefined;
  const jitter = Math.round((Math.sin(Date.now() / 7000) * 0.3) * 10) / 10;
  return {
    device_id: node.id,
    fw: node.firmware ?? 'unknown',
    temp: Math.round((node.base_temp + jitter) * 10) / 10,
    humidity: node.humidity,
    uptime_sec: Math.max(1, Math.floor((Date.now() - node.boot_time_ms) / 1000)),
    default_login: node.default_login,
    telnet_open: node.telnet_open,
    mqtt_tls: node.mqtt_tls,
    last_telemetry_at: new Date().toISOString(),
  };
}

export function applyControllerCommand(
  deviceId: string,
  action: string,
  value: string
): {
  commandMessage: MqttMessage;
  ackMessage: MqttMessage;
  node: SimulatedHardwareNode;
} {
  const node = getHardwareNode(deviceId);
  if (!node) {
    throw new Error(`Device "${deviceId}" is not reachable on the local MQTT broker.`);
  }
  if (!node.supports_mqtt) {
    throw new Error(
      `Device "${deviceId}" does not subscribe to SentinelX MQTT command topics.`
    );
  }

  const now = new Date();
  const cmdId = `mqtt-cmd-${now.getTime()}`;
  const commandTopic = `sentinelx/${deviceId}/command`;
  const commandPayload = { action, value };

  // Apply approved remediation to the board state
  let changeSummary = '';
  if (action === 'update_fw') {
    node.firmware = value;
    changeSummary = `Firmware flashed to signed release ${value} and HTTP banner updated.`;
  } else if (action === 'disable_default_login' && value === 'true') {
    node.default_login = false;
    changeSummary = 'Factory default admin credentials disabled on HTTP management stack.';
  } else if (action === 'close_port' && value === '23') {
    node.telnet_open = false;
    changeSummary = 'Debug Telnet service on TCP port 23 stopped and closed.';
  } else if (action === 'enable_tls' && value === 'true') {
    node.mqtt_tls = true;
    changeSummary = 'MQTT transport switched to TLS 1.3 (port 8883).';
  } else if (action === 'rotate_mqtt_token') {
    changeSummary = 'Device MQTT client authentication token rotated.';
  } else {
    changeSummary = `Applied ${action}=${value}.`;
  }

  const commandMessage: MqttMessage = {
    id: cmdId,
    timestamp: now.toISOString(),
    direction: 'controller_to_device',
    topic: commandTopic,
    payload: commandPayload,
  };

  const ackTime = new Date(now.getTime() + 180);
  const ackTopic = `sentinelx/${deviceId}/state`;
  const ackPayload: Record<string, unknown> = {
    device_id: node.id,
    status: 'applied',
    action,
    value,
    fw: node.firmware,
    default_login: node.default_login,
    telnet_open: node.telnet_open,
    mqtt_tls: node.mqtt_tls,
    http_banner: getHttpBanner(node),
    message: changeSummary,
  };

  const ackMessage: MqttMessage = {
    id: `mqtt-ack-${ackTime.getTime()}`,
    timestamp: ackTime.toISOString(),
    direction: 'device_ack',
    topic: ackTopic,
    payload: ackPayload,
  };

  return { commandMessage, ackMessage, node };
}
