/**
 * FR-4: Scans shall be restricted to a configured private local subnet
 * and shall reject public IP ranges, loopback, and link-local/metadata ranges.
 */

export interface SubnetValidationResult {
  valid: boolean;
  normalized?: string;
  reason?: string;
}

const CIDR_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

function isPrivateRfc1918(o1: number, o2: number): boolean {
  if (o1 === 10) return true; // 10.0.0.0/8
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12
  if (o1 === 192 && o2 === 168) return true; // 192.168.0.0/16
  return false;
}

export function validateAuthorizedSubnet(rawSubnet: unknown): SubnetValidationResult {
  if (typeof rawSubnet !== 'string' || rawSubnet.trim().length === 0) {
    return {
      valid: false,
      reason: 'A local CIDR subnet (for example 192.168.43.0/24) is required.',
    };
  }

  const trimmed = rawSubnet.trim();
  const match = CIDR_REGEX.exec(trimmed);
  if (!match) {
    return {
      valid: false,
      reason: 'Invalid subnet format. Use IPv4 CIDR notation such as 192.168.43.0/24.',
    };
  }

  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  const prefix = Number(match[5]);

  if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    return {
      valid: false,
      reason: 'IPv4 octets must be between 0 and 255.',
    };
  }

  if (Number.isNaN(prefix) || prefix < 24 || prefix > 30) {
    return {
      valid: false,
      reason: 'Authorized local scans are restricted to /24–/30 subnet masks to prevent wide network sweeps.',
    };
  }

  const [o1, o2] = octets;

  if (o1 === 127) {
    return {
      valid: false,
      reason: 'Loopback addresses (127.0.0.0/8) are blocked by scan policy.',
    };
  }

  if (o1 === 169 && o2 === 254) {
    return {
      valid: false,
      reason: 'Link-local and metadata ranges (169.254.0.0/16) are blocked by scan policy.',
    };
  }

  if (!isPrivateRfc1918(o1, o2)) {
    return {
      valid: false,
      reason: `Blocked by FR-4 policy: ${trimmed} is a public IP range. SentinelX only scans authorized private local networks (192.168.x.x, 10.x.x.x, 172.16–31.x.x).`,
    };
  }

  return {
    valid: true,
    normalized: `${octets.join('.')}/${prefix}`,
  };
}

/**
 * Treat HTTP banners and hardware strings as untrusted input (Section 10).
 * Strips control characters, HTML tags, and caps length before storage or LLM input.
 */
export function sanitizeUntrustedBanner(raw: string): string {
  return raw
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);
}
