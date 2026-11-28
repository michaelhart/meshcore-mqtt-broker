/**
 * CoreDrive / CoreScope Client Topic Support (`meshcore/client/{PUBLIC_KEY}/{subtopic}`)
 *
 * Self-contained module with zero dependencies on fork-specific modules so it can
 * be ported cleanly to upstream `michaelhart/meshcore-mqtt-broker`.
 */

export const ALLOWED_CLIENT_SUBTOPICS: ReadonlySet<string> = new Set([
  'packets',
  'rf',
  'regions',
  'names',
  'uplink',
]);

export interface ClientTopicConfig {
  enabled: boolean;
  allowedPubkeys: Set<string> | null;
  rateLimitBurst: number;
  rateLimitPerSec: number;
  maxConnectionsDefault: number;
  maxConnectionsPerIp: number;
  allowLimitedSubscribers: boolean;
  peerForwardEnabled: boolean;
}

export interface ClientTopicValidationResult {
  valid: boolean;
  action: 'allow' | 'drop_silently' | 'disconnect';
  error?: string;
  normalizedTopic?: string;
  normalizedPubkey?: string;
  subtopic?: string;
}

export interface ClientPayloadValidationResult {
  valid: boolean;
  error?: string;
  parsedMessage?: any;
}

export interface ClientRateLimiterStats {
  trackedPubkeys: number;
  trackedIPs: number;
  totalDropped: number;
  burst: number;
  refillPerSec: number;
}

interface TokenBucketEntry {
  tokens: number;
  lastRefill: number;
  lastSeen: number;
}

const CLIENT_PUBKEY_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX_STRING_REGEX = /^[0-9a-fA-F]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F-\u009F]/;

/**
 * Validate a 64-character hexadecimal MeshCore companion public key.
 */
export function isValidClientPubkey(value: string): boolean {
  return typeof value === 'string' && CLIENT_PUBKEY_REGEX.test(value);
}

/**
 * Determine whether an MQTT topic targets the `meshcore/client/...` namespace
 * (case-insensitive on the second segment so mixed-case variants never fall
 * through to IATA observer validation).
 */
export function isClientTopic(topic: string): boolean {
  if (typeof topic !== 'string') return false;
  const parts = topic.split('/');
  return parts.length >= 2 && parts[0] === 'meshcore' && parts[1].trim().toLowerCase() === 'client';
}

/**
 * Parse `CLIENT_ALLOWED_PUBKEYS` into a lowercased Set, or null if unset/empty.
 */
export function parseAllowedClientPubkeys(raw?: string): Set<string> | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }

  const allowed = new Set<string>();
  const tokens = trimmed.split(',').map((t) => t.trim()).filter((t) => t.length > 0);
  for (const token of tokens) {
    if (isValidClientPubkey(token)) {
      allowed.add(token.toLowerCase());
    } else {
      console.warn(
        `[CONFIG] Warning: Ignoring invalid pubkey in CLIENT_ALLOWED_PUBKEYS (expected 64 hex chars)`
      );
    }
  }

  return allowed.size > 0 ? allowed : null;
}

/**
 * Validate and canonicalize a `meshcore/client/{PUBLIC_KEY}/{subtopic}` topic.
 * Returns `disconnect` for structural/ACL violations and `drop_silently` for
 * disallowed/unknown subtopics under the client's own pubkey (avoiding QoS 1
 * reconnect storms).
 */
export function validateClientTopic(
  topic: string,
  authenticatedPubkey?: string
): ClientTopicValidationResult {
  if (!topic || topic.includes('\0') || topic.includes('+') || topic.includes('#')) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Invalid characters or wildcards in client topic',
    };
  }

  const parts = topic.split('/');
  if (parts.length !== 4 || parts.some((p) => p.length === 0 || p !== p.trim())) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Client topic must be meshcore/client/{PUBLIC_KEY}/{subtopic} format (4 non-empty segments)',
    };
  }

  if (parts[0] !== 'meshcore' || parts[1].toLowerCase() !== 'client') {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Client publish must target meshcore/client/{PUBLIC_KEY}/{subtopic}',
    };
  }

  if (!isValidClientPubkey(parts[2])) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Public key in client topic must be 64 hex characters',
    };
  }

  const lowerPubkey = parts[2].toLowerCase();
  if (authenticatedPubkey !== undefined && lowerPubkey !== authenticatedPubkey.toLowerCase()) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Public key in client topic must match authenticated public key',
    };
  }

  const subtopic = parts[3];
  if (subtopic === 'internal') {
    return {
      valid: false,
      action: 'drop_silently',
      error: 'Clients cannot publish to /internal directly',
    };
  }

  if (!ALLOWED_CLIENT_SUBTOPICS.has(subtopic)) {
    return {
      valid: false,
      action: 'drop_silently',
      error: `Disallowed client subtopic: ${subtopic}`,
    };
  }

  return {
    valid: true,
    action: 'allow',
    normalizedTopic: `meshcore/client/${lowerPubkey}/${subtopic}`,
    normalizedPubkey: lowerPubkey,
    subtopic,
  };
}

function isPlainObject(value: any): value is Record<string, any> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateGpsObject(gps: any): string | null {
  if (!isPlainObject(gps)) {
    return 'gps must be a JSON object';
  }
  if (typeof gps.lat !== 'number' || !Number.isFinite(gps.lat) || gps.lat < -90 || gps.lat > 90) {
    return 'gps.lat must be a finite number between -90 and 90';
  }
  if (typeof gps.lon !== 'number' || !Number.isFinite(gps.lon) || gps.lon < -180 || gps.lon > 180) {
    return 'gps.lon must be a finite number between -180 and 180';
  }
  if (
    gps.acc_m !== undefined &&
    gps.acc_m !== null &&
    (typeof gps.acc_m !== 'number' || !Number.isFinite(gps.acc_m) || gps.acc_m < 0)
  ) {
    return 'gps.acc_m must be a non-negative finite number';
  }
  return null;
}

function validateOptionalFiniteNumber(value: any, fieldName: string): string | null {
  if (value !== undefined && value !== null && (typeof value !== 'number' || !Number.isFinite(value))) {
    return `${fieldName} must be a finite number`;
  }
  return null;
}

/**
 * Validate per-subtopic JSON schema for `meshcore/client/*` payloads so junk or
 * malformed data is dropped before reaching CoreScope or other subscribers.
 */
export function validateClientPayload(
  subtopic: string,
  payload: Buffer | string,
  expectedPubkey: string,
  maxRawPacketBytes: number = 255,
  preParsedJson?: any
): ClientPayloadValidationResult {
  let msg: any = preParsedJson;
  if (msg === undefined) {
    try {
      const payloadStr = Buffer.isBuffer(payload) ? payload.toString('utf-8') : payload;
      msg = JSON.parse(payloadStr);
    } catch {
      return { valid: false, error: 'Invalid JSON payload' };
    }
  }

  if (!isPlainObject(msg)) {
    return { valid: false, error: 'Client payload must be a JSON object' };
  }

  if (Object.prototype.hasOwnProperty.call(msg, 'origin_id') && msg.origin_id !== undefined) {
    if (typeof msg.origin_id !== 'string' || msg.origin_id.trim().length === 0) {
      return { valid: false, error: 'origin_id must be a non-empty string when present' };
    }
    if (msg.origin_id.trim().toLowerCase() !== expectedPubkey.toLowerCase()) {
      return { valid: false, error: 'origin_id must match authenticated public key' };
    }
  }

  switch (subtopic) {
    case 'packets': {
      if (
        typeof msg.raw !== 'string' ||
        msg.raw.length < 4 ||
        msg.raw.length % 2 !== 0 ||
        !HEX_STRING_REGEX.test(msg.raw)
      ) {
        return { valid: false, error: 'packets payload requires valid even-length hex raw field' };
      }
      if (msg.raw.length / 2 > maxRawPacketBytes) {
        return {
          valid: false,
          error: `packets raw payload exceeds ${maxRawPacketBytes} bytes`,
        };
      }
      const gpsErr = validateGpsObject(msg.gps);
      if (gpsErr) {
        return { valid: false, error: gpsErr };
      }
      for (const dirKey of ['direction', 'Direction'] as const) {
        if (msg[dirKey] !== undefined) {
          if (
            typeof msg[dirKey] !== 'string' ||
            (msg[dirKey].toLowerCase() !== 'rx' && msg[dirKey].toLowerCase() !== 'tx')
          ) {
            return { valid: false, error: `${dirKey} must be "rx" or "tx"` };
          }
        }
      }
      for (const numKey of ['SNR', 'snr', 'RSSI', 'rssi'] as const) {
        const numErr = validateOptionalFiniteNumber(msg[numKey], numKey);
        if (numErr) {
          return { valid: false, error: numErr };
        }
      }
      break;
    }

    case 'rf': {
      const gpsErr = validateGpsObject(msg.gps);
      if (gpsErr) {
        return { valid: false, error: gpsErr };
      }
      if (
        typeof msg.uptime_secs !== 'number' ||
        !Number.isFinite(msg.uptime_secs) ||
        msg.uptime_secs < 0
      ) {
        return { valid: false, error: 'rf payload requires non-negative finite uptime_secs' };
      }
      break;
    }

    case 'regions': {
      if (typeof msg.target !== 'string' || !isValidClientPubkey(msg.target.trim())) {
        return { valid: false, error: 'regions payload requires 64-hex target pubkey' };
      }
      if (!Array.isArray(msg.regions) || msg.regions.length > 64) {
        return { valid: false, error: 'regions payload requires regions array (max 64 entries)' };
      }
      for (const entry of msg.regions) {
        if (typeof entry !== 'string' || entry.replace(/\0+$/, '').length > 64) {
          return { valid: false, error: 'regions entries must be strings of at most 64 chars' };
        }
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    case 'names': {
      if (typeof msg.target !== 'string' || !isValidClientPubkey(msg.target.trim())) {
        return { valid: false, error: 'names payload requires 64-hex target pubkey' };
      }
      if (typeof msg.name !== 'string') {
        return { valid: false, error: 'names payload requires string name' };
      }
      const cleaned = msg.name.replace(/\0+$/, '').trim();
      if (
        cleaned.length === 0 ||
        Array.from(cleaned).length > 31 ||
        CONTROL_CHAR_REGEX.test(cleaned)
      ) {
        return {
          valid: false,
          error: 'names payload name must be 1-31 non-control characters',
        };
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    case 'uplink': {
      if (
        typeof msg.tag !== 'string' ||
        msg.tag.trim().length === 0 ||
        msg.tag.length > 128
      ) {
        return { valid: false, error: 'uplink payload requires non-empty tag (max 128 chars)' };
      }
      if (
        typeof msg.channel !== 'string' ||
        msg.channel.trim().length === 0 ||
        msg.channel.length > 64
      ) {
        return { valid: false, error: 'uplink payload requires non-empty channel (max 64 chars)' };
      }
      if (msg.echoes !== undefined && (!Array.isArray(msg.echoes) || msg.echoes.length > 64)) {
        return { valid: false, error: 'uplink echoes must be an array of at most 64 entries' };
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    default:
      return { valid: false, error: `Unsupported client subtopic: ${subtopic}` };
  }

  return { valid: true, parsedMessage: msg };
}

/**
 * Burst-tolerant, memory-bounded dual token-bucket rate limiter for mobile
 * `meshcore/client/*` publishers (per companion pubkey + per client IP).
 * Excess packets are soft-dropped without triggering a 4-hour mute or
 * disconnecting the client.
 */
export class ClientRateLimiter {
  private readonly pubkeyBuckets = new Map<string, TokenBucketEntry>();
  private readonly ipBuckets = new Map<string, TokenBucketEntry>();
  private readonly burst: number;
  private readonly refillPerSec: number;
  private readonly ipBurst: number;
  private readonly ipRefillPerSec: number;
  private readonly maxEntries: number;
  private readonly idleEvictMs: number;
  private cleanupInterval?: NodeJS.Timeout;
  private totalDropped = 0;

  constructor(
    burst: number = 150,
    refillPerSec: number = 5,
    maxEntries: number = 10_000,
    cleanupIntervalMs: number = 300_000,
    idleEvictMs: number = 600_000
  ) {
    this.burst = Math.max(1, burst);
    this.refillPerSec = Math.max(0.1, refillPerSec);
    this.ipBurst = this.burst * 3;
    this.ipRefillPerSec = this.refillPerSec * 3;
    this.maxEntries = Math.max(1, maxEntries);
    this.idleEvictMs = Math.max(1000, idleEvictMs);

    if (cleanupIntervalMs > 0) {
      this.cleanupInterval = setInterval(() => {
        this.cleanupExpired();
      }, cleanupIntervalMs);
      if (this.cleanupInterval.unref) {
        this.cleanupInterval.unref();
      }
    }
  }

  private pruneMap(map: Map<string, TokenBucketEntry>, now: number): void {
    for (const [key, entry] of map.entries()) {
      if (now - entry.lastSeen >= this.idleEvictMs) {
        map.delete(key);
      }
    }
  }

  private getOrCreateBucket(
    map: Map<string, TokenBucketEntry>,
    key: string,
    capacity: number,
    refillPerSec: number,
    now: number
  ): TokenBucketEntry {
    let entry = map.get(key);
    if (!entry) {
      if (map.size >= this.maxEntries) {
        this.pruneMap(map, now);
        if (map.size >= this.maxEntries) {
          const oldestKey = map.keys().next().value;
          if (oldestKey !== undefined) {
            map.delete(oldestKey);
          }
        }
      }
      entry = { tokens: capacity, lastRefill: now, lastSeen: now };
      map.set(key, entry);
      return entry;
    }

    const elapsedSec = Math.max(0, (now - entry.lastRefill) / 1000);
    if (elapsedSec > 0) {
      entry.tokens = Math.min(capacity, entry.tokens + elapsedSec * refillPerSec);
      entry.lastRefill = now;
    }
    entry.lastSeen = now;
    // Refresh insertion order
    map.delete(key);
    map.set(key, entry);
    return entry;
  }

  /**
   * Attempt to consume 1 token for the given pubkey and optional client IP.
   * Returns true if allowed, false if rate-limited (soft-drop).
   */
  public consume(pubkey: string, ip?: string, now: number = Date.now()): boolean {
    const normalizedKey = pubkey.toLowerCase();
    const pubkeyBucket = this.getOrCreateBucket(
      this.pubkeyBuckets,
      normalizedKey,
      this.burst,
      this.refillPerSec,
      now
    );

    const normalizedIp = ip && ip.trim().length > 0 ? ip.trim() : undefined;
    const ipBucket = normalizedIp
      ? this.getOrCreateBucket(
          this.ipBuckets,
          normalizedIp,
          this.ipBurst,
          this.ipRefillPerSec,
          now
        )
      : undefined;

    if (pubkeyBucket.tokens < 1 || (ipBucket && ipBucket.tokens < 1)) {
      this.totalDropped++;
      return false;
    }

    pubkeyBucket.tokens -= 1;
    if (ipBucket) {
      ipBucket.tokens -= 1;
    }
    return true;
  }

  public cleanupExpired(now: number = Date.now()): void {
    this.pruneMap(this.pubkeyBuckets, now);
    this.pruneMap(this.ipBuckets, now);
  }

  public getStats(): ClientRateLimiterStats {
    return {
      trackedPubkeys: this.pubkeyBuckets.size,
      trackedIPs: this.ipBuckets.size,
      totalDropped: this.totalDropped,
      burst: this.burst,
      refillPerSec: this.refillPerSec,
    };
  }

  public destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = undefined;
    }
    this.pubkeyBuckets.clear();
    this.ipBuckets.clear();
    this.totalDropped = 0;
  }
}
