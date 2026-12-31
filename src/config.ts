import { config as dotenvConfig } from 'dotenv';
import type { AbuseConfig } from './abuse-detector.js';

// Load environment variables
dotenvConfig();

// Validate required environment variables
function validateRequiredEnvVars(vars: string[]): void {
  for (const envVar of vars) {
    if (process.env[envVar] === undefined) {
      console.error(`FATAL: Missing required environment variable: ${envVar}`);
      console.error(`Please check your .env file and ensure all variables from .env.example are set.`);
      process.exit(1);
    }
  }
}

/** An optional whole-number setting. A value that is not one stops the broker, like a missing required one. */
function optionalInteger(name: string, defaultValue: number, min = 0): number {
  const text = process.env[name]?.trim();
  if (!text) return defaultValue;
  const value = Number(text);
  if (!Number.isInteger(value) || value < min) {
    console.error(`FATAL: ${name} must be a whole number of at least ${min} (got "${text}")`);
    process.exit(1);
  }
  return value;
}

// Validate and load MQTT configuration
export function loadMqttConfig() {
  validateRequiredEnvVars([
    'MQTT_WS_PORT',
    'MQTT_HOST',
    'AUTH_EXPECTED_AUDIENCE',
  ]);

  return {
    wsPort: parseInt(process.env.MQTT_WS_PORT!),
    host: process.env.MQTT_HOST!,
    expectedAudience: process.env.AUTH_EXPECTED_AUDIENCE!,
    // Refuse tokens whose iat is more than this many seconds ahead of the broker's clock (0 = any)
    maxIatAheadSeconds: optionalInteger('AUTH_MAX_IAT_AHEAD_SECONDS', 0),
    // Disconnect connected publisher sessions once their login token exp has passed (default: false)
    disconnectExpiredSessions: process.env.DISCONNECT_EXPIRED_SESSIONS === 'true',
    // On SIGTERM: stop listening and close the clients one after the other over this many seconds, so that they do not all
    // connect again at once (0 = all at once). Whatever stops the broker has to wait at least that long
    drainSeconds: optionalInteger('SHUTDOWN_DRAIN_SECONDS', 0),
  };
}

// Limits per client address (IPv6 addresses count per /64)
export function loadAddressLimitsConfig() {
  return {
    // Connections one address may have open at a time, publishers and subscribers alike
    maxConnectionsPerIP: optionalInteger('MAX_CONNECTIONS_PER_IP', 100, 1),
    // Messages per second all publishers behind one address may send together (0 = no limit),
    // and the burst they may send at once, e.g. backlogs after a reconnect
    publishRatePerIP: optionalInteger('PUBLISH_RATE_PER_IP', 50),
    publishBurstPerIP: optionalInteger('PUBLISH_BURST_PER_IP', 5000, 1),
    // Public keys this broker does not know yet that one address may log in with per hour (0 = no limit)
    newKeysPerIPPerHour: optionalInteger('NEW_KEYS_PER_IP_PER_HOUR', 20),
  };
}

// Limits per publisher session/key
export function loadPublisherLimitsConfig() {
  return {
    // Largest publish payload a publisher may send (bytes)
    publishMaxBytes: optionalInteger('PUBLISH_MAX_BYTES', 16384, 1),
    // Concurrent connections one public key may have open at a time
    maxConnectionsPerKey: optionalInteger('MAX_CONNECTIONS_PER_KEY', 3, 1),
  };
}

// Validate and load subscriber configuration
export function loadSubscriberConfig() {
  validateRequiredEnvVars([
    'SUBSCRIBER_MAX_CONNECTIONS_DEFAULT',
  ]);

  return {
    defaultMaxConnections: parseInt(process.env.SUBSCRIBER_MAX_CONNECTIONS_DEFAULT!),
  };
}

// Validate and load abuse detection configuration
export function loadAbuseConfig(): AbuseConfig {
  validateRequiredEnvVars([
    'ABUSE_DUPLICATE_WINDOW_SIZE',
    'ABUSE_DUPLICATE_WINDOW_MS',
    'ABUSE_DUPLICATE_THRESHOLD',
    'ABUSE_BUCKET_CAPACITY',
    'ABUSE_BUCKET_REFILL_RATE',
    'ABUSE_MAX_PACKET_SIZE',
    'ABUSE_MAX_TOPICS_PER_DAY',
    'ABUSE_ANOMALY_THRESHOLD',
    'ABUSE_MAX_IATA_CHANGES_24H',
    'ABUSE_TOPIC_HISTORY_SIZE',
    'ABUSE_TOPIC_HISTORY_WINDOW_MS',
    'ABUSE_PERSISTENCE_PATH',
    'ABUSE_PERSISTENCE_INTERVAL_MS',
    'ABUSE_ENFORCEMENT_ENABLED',
  ]);

  return {
    duplicateWindowSize: parseInt(process.env.ABUSE_DUPLICATE_WINDOW_SIZE!),
    duplicateWindowMs: parseInt(process.env.ABUSE_DUPLICATE_WINDOW_MS!),
    duplicateThreshold: parseInt(process.env.ABUSE_DUPLICATE_THRESHOLD!),
    maxDuplicatesPerPacket: parseInt(process.env.ABUSE_MAX_DUPLICATES_PER_PACKET || '5'),
    duplicateRateThreshold: parseFloat(process.env.ABUSE_DUPLICATE_RATE_THRESHOLD || '0.3'),
    duplicateRateWindowMs: parseInt(process.env.ABUSE_DUPLICATE_RATE_WINDOW_MS || '300000'),
    bucketCapacity: parseInt(process.env.ABUSE_BUCKET_CAPACITY!),
    bucketRefillRate: parseFloat(process.env.ABUSE_BUCKET_REFILL_RATE!),
    maxPacketSize: parseInt(process.env.ABUSE_MAX_PACKET_SIZE!),
    maxTopicsPerDay: parseInt(process.env.ABUSE_MAX_TOPICS_PER_DAY!),
    anomalyThreshold: parseInt(process.env.ABUSE_ANOMALY_THRESHOLD!),
    maxIataChanges24h: parseInt(process.env.ABUSE_MAX_IATA_CHANGES_24H!),
    topicHistorySize: parseInt(process.env.ABUSE_TOPIC_HISTORY_SIZE!),
    topicHistoryWindowMs: parseInt(process.env.ABUSE_TOPIC_HISTORY_WINDOW_MS!),
    persistencePath: process.env.ABUSE_PERSISTENCE_PATH!,
    persistenceIntervalMs: parseInt(process.env.ABUSE_PERSISTENCE_INTERVAL_MS!),
    // Optional; defaults to 7 days. Clients with no activity within this window are evicted.
    stateRetentionMs: parseInt(process.env.ABUSE_STATE_RETENTION_MS || '604800000'),
    enforcementEnabled: process.env.ABUSE_ENFORCEMENT_ENABLED === 'true',
  };
}

