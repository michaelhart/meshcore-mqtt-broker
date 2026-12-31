import type { EventEmitter } from 'node:events';
import { createServer } from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { Aedes } from 'aedes';
import type { AedesPublishPacket, Client } from 'aedes';
import { WebSocketServer } from 'ws';
import { loadMqttConfig, loadAbuseConfig, loadSubscriberConfig, loadAddressLimitsConfig, loadPublisherLimitsConfig } from './config.js';
import { AbuseDetector } from './abuse-detector.js';
import { Blocklist } from './blocklist.js';
import { BlocklistHits, tokenClaims } from './blocklist-hits.js';
import type { ClientTrustState } from './abuse-detector.js';
import { verifyAuthToken } from './auth-token.js';
import type { AuthTokenPayload } from './auth-token.js';
import { getClientIP } from './ip-utils.js';
import { debug, printable } from './log.js';
import { disconnectExpiredPublishers, purgeBlockedRetained } from './maintenance.js';
import { MemoryStore } from './memory-store.js';
import { KeyConnections, NewKeyLimiter, TokenBuckets } from './publish-limits.js';
import { RateLimiter, rateLimitKey } from './rate-limiter.js';
import { SubscriberRole, Subscribers, acceptsPassword, loadEnvSubscribers, mayReceive, maySubscribe } from './subscribers.js';
import type { Subscriber } from './subscribers.js';
import { MAX_SUBSCRIPTIONS, MAX_TOPIC_LEVELS, checkPublishTopic, checkSubscribeTopic } from './topics.js';
import type { PublishTopic } from './topics.js';
import { WebSocketStream } from './websocket-stream.js';

const KB = 1024;
const MB = 1024 * KB;

// Largest WebSocket message accepted. Observers send well under 10 KB.
const MAX_MESSAGE_BYTES = 256 * KB;
// Unsent data to hold for a subscriber that reads slowly before it is dropped
const MAX_SUBSCRIBER_BACKLOG_BYTES = 32 * MB;
// Subscribers get many small messages; send what arrived within this time as one frame
const SUBSCRIBER_BATCH_MS = 10;
// Wait this long before closing the socket of an ended session, so a client that
// will fail again right away does not reconnect in a tight loop
const SESSION_CLOSE_DELAY_MS = 30000;

// Messages one public key may send: a steady rate, and a burst for a backlog.
// Client addresses have limits of their own (see loadAddressLimitsConfig).
const PUBLISH_RATE_PER_SECOND = 50;
const PUBLISH_BURST = 1000;

// The /internal message repeats the login details and trust state, which change slowly
const INTERNAL_INTERVAL_MS = 60000;
const INTERNAL_MIN_INTERVAL_MS = 5000;

const MAX_CACHED_TOPICS = 16;

const MAINTENANCE_INTERVAL_MS = 60000;
const SUBSCRIBER_STATS_TOPIC = '$SYS/broker/subscribers';
// An admin publishes a subscriber list here
const SUBSCRIBER_LIST_TOPIC = '$SYS/broker/subscribers/set';
const SUBSCRIBER_STATS_INTERVAL_MS = 10000;
const SUBSCRIBER_STATS_DEBOUNCE_MS = 500;
// How long after a publisher's last status an older one is still recognized
const STATUS_MEMORY_MS = 24 * 60 * 60 * 1000;

const mqttConfig = loadMqttConfig();
const abuseConfig = loadAbuseConfig();
const subscriberConfig = loadSubscriberConfig();
const addressLimits = loadAddressLimitsConfig();
const publisherLimits = loadPublisherLimitsConfig();

const WS_PORT = mqttConfig.wsPort;
const HOST = mqttConfig.host;
const EXPECTED_AUDIENCE = mqttConfig.expectedAudience;
// Tokens issued further ahead than this are counted as from a device whose clock runs ahead
const CLOCK_AHEAD_SECONDS = 300;

// Client types
enum ClientType {
  SUBSCRIBER = 'subscriber',
  PUBLISHER = 'publisher'
}

interface PublisherSession {
  type: ClientType.PUBLISHER;
  logPrefix: string;
  publicKey: string;
  tokenPayload: AuthTokenPayload;
  topics: Map<string, PublishTopic>;
  subscriptions: Set<string>;
  internalSentAt: number;
  internalLocation: string;
}

interface SubscriberSession {
  type: ClientType.SUBSCRIBER;
  logPrefix: string;
  username: string;
  password: string; // To check it against a new list
  account: Subscriber;
  subscriptions: Set<string>;
  messagesDelivered: number;
}

/** An Aedes client plus what we know about it once it has logged in */
type BrokerClient = Omit<Client, 'id' | 'conn'> & {
  id: string;
  conn: WebSocketStream;
  session?: PublisherSession | SubscriberSession;
  _disconnected?: boolean;
};

const envSubscribers = loadEnvSubscribers(process.env, subscriberConfig.defaultMaxConnections);
if (envSubscribers.size === 0) {
  console.log('[CONFIG] No subscriber users configured');
} else {
  console.log(`[CONFIG] Default max connections per subscriber: ${subscriberConfig.defaultMaxConnections}`);
}
const subscribers = new Subscribers(envSubscribers, process.env.SUBSCRIBERS_PATH?.trim() || '/data/subscribers.json', subscriberConfig.defaultMaxConnections);

// Track active connections per subscriber username, oldest first
const subscriberActiveConnections = new Map<string, Set<WebSocketStream>>();

// Counters for the periodic status line
const counters = {
  received: 0, receivedBytes: 0, denied: 0, delivered: 0, logins: 0, failedLogins: 0, slowClients: 0,
  addressLimited: 0, // Messages refused because the sender's address went over its limit
  newKeysRefused: 0, // Logins refused because the address used too many new public keys this hour
  clockAhead: 0,     // Accepted logins whose token iat was over CLOCK_AHEAD_SECONDS ahead of ours
  blocked: 0,        // Connections and logins refused, and clients disconnected, by the blocklist
};
const streams = new Set<WebSocketStream>();

// Create Aedes MQTT broker
const store = new MemoryStore();
const aedes = new Aedes({
  persistence: store,
  maxTopicLevels: MAX_TOPIC_LEVELS,
  maxSubscriptions: MAX_SUBSCRIPTIONS,
  maxInflightInbound: 20,
});
await aedes.listen();

// Rate limiting for failed connections
const rateLimiter = new RateLimiter(60000, 10, 300000);

// Public keys and client addresses listed in BLOCKLIST_PATH, read again when the file changes
const blocklist = new Blocklist(process.env.BLOCKLIST_PATH?.trim() || '/data/blocklist.txt');
// Every refusal by the blocklist, with the address it came from (BLOCKLIST_HITS_PATH)
const blocklistHits = new BlocklistHits(process.env.BLOCKLIST_HITS_PATH?.trim() || '/data/blocklist-hits.jsonl');

// The one /internal topic that is retained for each publisher
const internalTopics = new Map<string, string>();
function deleteInternalRetained(publicKey: string): void {
  const topic = internalTopics.get(publicKey);
  if (topic) {
    internalTopics.delete(publicKey);
    store.deleteRetained(topic);
  }
}

// Track active connections per publisher public key
const publisherActiveConnections = new KeyConnections<WebSocketStream>(publisherLimits.maxConnectionsPerKey);

// Payloads silenced by abuse detection when enforcement is enabled
const silencedPayloads = new WeakSet<Buffer>();

// Abuse detection
const abuseDetector = new AbuseDetector(abuseConfig, deleteInternalRetained);

// Helper to get client identifier for logging
function getClientLogPrefix(client: BrokerClient | null | undefined): string {
  if (!client) return '[UNKNOWN]';
  return client.session?.logPrefix ?? `[C:${printable(client.id, 64)}]`;
}

// Connections that need no (further) failure recorded when they close
const failureRecorded = new WeakSet<WebSocketStream>();
// Connections refused or closed because of the blocklist, logged at debug level only
const blocklisted = new WeakSet<WebSocketStream>();

function recordFailedLogin(stream: WebSocketStream): void {
  counters.failedLogins++;
  failureRecorded.add(stream);
  if (rateLimiter.recordFailure(stream.clientIP)) {
    console.log(`[RATE_LIMIT] IP ${printable(stream.clientIP, 64)} has been blocked`);
  }
}
// This broker carries a live feed: nothing is kept for clients that are away
aedes.preConnect = (_client, packet, callback) => {
  packet.clean = true;
  callback(null, true);
};

// Authentication handler
aedes.authenticate = (aedesClient, username, password, callback) => {
  const client = aedesClient as unknown as BrokerClient;
  let accepted = false;
  try {
    accepted = logIn(client, username?.toString() || '', password?.toString() || '');
  } catch (error) {
    console.error(`${getClientLogPrefix(client)} [AUTH] Error during authentication:`, error);
  }
  callback(null, accepted);
};

/** Check the login and set up the client's session. Returns whether it is accepted. */
function logIn(client: BrokerClient, usernameStr: string, passwordStr: string): boolean {
  const stream = client.conn;

  const reject = (reason: string): false => {
    console.log(`${getClientLogPrefix(client)} [AUTH] ✗ ${reason}`);
    return false;
  };

  // Check if this is a subscriber login
  const account = subscribers.get(usernameStr);
  if (account) {
    // Turned off by an admin. Not a failed login, which would count against everyone behind the address.
    if (account.passwords.length === 0) {
      failureRecorded.add(stream);
      return reject(`Subscriber is turned off (${usernameStr})`);
    }
    if (!acceptsPassword(account, passwordStr)) {
      recordFailedLogin(stream);
      return reject(`Subscriber authentication failed - Invalid password (${usernameStr})`);
    }

    // Sessions belong to the account that opened them, whatever client ID they chose
    const clientId = `${usernameStr}/${client.id}`;

    // Check connection limit before allowing. A connection with the same client ID
    // does not count, because this one replaces it.
    const { role, maxConnections: maxConn } = account;
    const activeConns = subscriberActiveConnections.get(usernameStr) ?? new Set();
    subscriberActiveConnections.set(usernameStr, activeConns);
    const others = [...activeConns].filter(conn => conn.client?.id !== clientId).length;
    if (others >= maxConn) {
      failureRecorded.add(stream);
      return reject(`Subscriber connection limit exceeded (${usernameStr}, ${others}/${maxConn})`);
    }

    activeConns.add(stream);
    stream.once('close', () => {
      activeConns.delete(stream);
      scheduleSubscriberStats();
    });

    client.id = clientId;
    client.session = {
      type: ClientType.SUBSCRIBER,
      logPrefix: `[S:${usernameStr}]`,
      username: usernameStr,
      password: passwordStr,
      account,
      subscriptions: new Set(),
      messagesDelivered: 0,
    };
    stream.authenticated = true;
    stream.maxOutputBytes = MAX_SUBSCRIBER_BACKLOG_BYTES;
    stream.batchMs = SUBSCRIBER_BATCH_MS;
    stream.closeDelayMs = SESSION_CLOSE_DELAY_MS;
    counters.logins++;
    scheduleSubscriberStats();
    console.log(`[S:${usernameStr}] [AUTH] ✓ Subscriber authenticated (role: ${role}, connections: ${others + 1}/${maxConn})`);
    return true;
  }

  // Otherwise, check for JWT-based publisher authentication
  // Username format: v1_{UPPERCASE_PUBLIC_KEY}
  const publicKey = usernameStr.substring(3).toUpperCase().trim();
  if (!usernameStr.startsWith('v1_') || !/^[0-9A-F]{64}$/.test(publicKey)) {
    recordFailedLogin(stream);
    return reject(`Invalid username format: ${printable(usernameStr, 80)}`);
  }

  // Refused before the token is checked, and not counted as a failed login
  if (blocklist.hasKey(publicKey)) {
    counters.blocked++;
    failureRecorded.add(stream);
    blocklisted.add(stream);
    stream.closeDelayMs = SESSION_CLOSE_DELAY_MS;
    debug(() => `${getClientLogPrefix(client)} [AUTH] ✗ Public key ${publicKey.substring(0, 8)} is in the blocklist`);
    blocklistHits.record({ kind: 'login', key: publicKey, ip: stream.clientIP, claims: tokenClaims(passwordStr), country: stream.country, userAgent: stream.userAgent });
    return false;
  }

  // Check new-key quota before Ed25519 verification so over-limit addresses do not spend verify CPU.
  // Read-only check here; the slot is only consumed after the token verifies.
  const address = rateLimitKey(stream.clientIP);
  const knownKey = Boolean(abuseDetector.getClientStats(publicKey));
  if (!knownKey && !newKeyLimiter.canAllow(address, publicKey)) {
    counters.newKeysRefused++;
    failureRecorded.add(stream);
    stream.closeDelayMs = SESSION_CLOSE_DELAY_MS;
    return reject(`New public key ${publicKey.substring(0, 8)} refused: ${printable(address, 64)} already logged in with ${newKeyLimiter.maxPerWindow} new keys this hour (NEW_KEYS_PER_IP_PER_HOUR)`);
  }

  const { payload, error } = verifyAuthToken(passwordStr, publicKey, { maxIatAheadSeconds: mqttConfig.maxIatAheadSeconds });
  if (!payload) {
    recordFailedLogin(stream);
    return reject(`Login failed for ${publicKey.substring(0, 8)}: ${error}`);
  }

  // Validate audience claim if configured
  if (EXPECTED_AUDIENCE && payload.aud !== EXPECTED_AUDIENCE) {
    recordFailedLogin(stream);
    return reject(`Invalid audience for ${publicKey.substring(0, 8)}: ${printable(payload.aud, 80)} (expected: ${EXPECTED_AUDIENCE})`);
  }

  // One address may log in with only so many keys the broker has not seen before. Keys it
  // already tracks (any that published within ABUSE_STATE_RETENTION_MS) always pass.
  // Not a failed login: that would block the address, and other observers behind it.
  if (!knownKey && !newKeyLimiter.allow(address, publicKey)) {
    counters.newKeysRefused++;
    failureRecorded.add(stream);
    stream.closeDelayMs = SESSION_CLOSE_DELAY_MS;
    return reject(`New public key ${publicKey.substring(0, 8)} refused: ${printable(address, 64)} already logged in with ${newKeyLimiter.maxPerWindow} new keys this hour (NEW_KEYS_PER_IP_PER_HOUR)`);
  }

  const logPrefix = `[O:${publicKey.substring(0, 8)}]`;
  const clientId = `${publicKey}/${client.id}`;
  // If this key is already at MAX_CONNECTIONS_PER_KEY, close its oldest connection(s)
  // and accept the new one (e.g. a reconnect after a half-open socket drop).
  const evicted = publisherActiveConnections.evictExcess(publicKey, clientId);
  if (evicted.length > 0) {
    for (const old of evicted) {
      if (old.client) old.client.will = null;
      old.closeReason ||= 'replaced by newer connection';
      old.closeDelayMs = 0;
      old.destroy();
    }
    if (publisherActiveConnections.shouldLogEviction(publicKey)) {
      console.log(`${logPrefix} [AUTH] Closed ${evicted.length} oldest connection${evicted.length === 1 ? '' : 's'} (MAX_CONNECTIONS_PER_KEY=${publisherLimits.maxConnectionsPerKey})`);
    }
  }

  publisherActiveConnections.add(publicKey, stream);
  stream.once('close', () => publisherActiveConnections.delete(publicKey, stream));

  client.id = clientId;
  client.session = {
    type: ClientType.PUBLISHER,
    logPrefix,
    publicKey,
    tokenPayload: payload,
    topics: new Map(),
    subscriptions: new Set(),
    internalSentAt: 0,
    internalLocation: '',
  };
  stream.authenticated = true;
  stream.closeDelayMs = SESSION_CLOSE_DELAY_MS;
  counters.logins++;
  if (payload.iat - Date.now() / 1000 > CLOCK_AHEAD_SECONDS) counters.clockAhead++;
  console.log(`${logPrefix} [AUTH] ✓ Publisher authenticated`);

  // Tracking of a new publisher starts with its first accepted message
  abuseDetector.recordConnection(publicKey, stream.clientIP);

  return true;
}

/** Publish the login details and trust state to the ADMIN-only /internal topic (contains PII) */
function publishInternal(session: PublisherSession, location: string, state: ClientTrustState): void {
  const now = Date.now();
  const interval = location === session.internalLocation ? INTERNAL_INTERVAL_MS : INTERNAL_MIN_INTERVAL_MS;
  if (now - session.internalSentAt < interval) return;
  session.internalSentAt = now;
  session.internalLocation = location;

  const { publicKey } = session;
  const topic = `meshcore/${location}/${publicKey}/internal`;

  // Retained so admins can see it later, one per tracked publisher
  const previousTopic = internalTopics.get(publicKey);
  if (previousTopic !== topic) {
    if (previousTopic) store.deleteRetained(previousTopic);
    internalTopics.set(publicKey, topic);
  }

  aedes.publish({
    cmd: 'publish',
    topic,
    payload: Buffer.from(JSON.stringify({
      origin_id: publicKey,
      timestamp: now,
      jwt_payload: session.tokenPayload,
      trust_state: getTrustMetrics(state),
    })),
    qos: 0,
    dup: false,
    retain: true,
  }, (err) => {
    if (err) {
      console.error(`${session.logPrefix} [INTERNAL] Failed to publish JWT payload:`, err);
    }
  });
}

function getTrustMetrics(trustState: ClientTrustState) {
  const { clockTracking } = trustState;
  const clockQuality = clockTracking.erraticJumps.length === 0 ? 'stable' :
                       clockTracking.erraticJumps.length < 3 ? 'syncing' : 'erratic';
  return {
    status: trustState.status,
    enforcement_enabled: abuseConfig.enforcementEnabled,
    totalPacketsReceived: trustState.totalPacketsReceived,
    totalPacketsSilenced: trustState.totalPacketsSilenced,
    duplicateCount: trustState.duplicateCount,
    anomalyCount: trustState.anomalyCount,
    anomalies: trustState.anomalies.slice(0, 20).map(a => ({
      type: a.type,
      details: a.details,
      timestamp: a.timestamp,
    })),
    peakRateObserved: Math.round(trustState.peakRateObserved * 100) / 100,
    tokenBucket: {
      tokens: Math.round(trustState.tokenBucket.tokens * 10) / 10,
      capacity: trustState.tokenBucket.capacity,
    },
    iataTracking: {
      currentIata: trustState.currentIata,
      iataChangeCount24h: trustState.iataChangeCount24h,
      iataHistory: trustState.iataHistory.map(h => h.iata),
    },
    clockTracking: {
      estimatedOffset: clockTracking.estimatedOffset ?
        Math.round(clockTracking.estimatedOffset / 1000) : undefined,
      erraticJumpCount: clockTracking.erraticJumps.length,
      lastDeviceTimestamp: clockTracking.lastDeviceTimestamp,
      clockQuality,
    },
    recentIPs: trustState.recentIPs.slice(0, 10).map(ip => ({
      ip: ip.ip,
      connectionCount: ip.connectionCount,
      lastSeen: ip.lastSeen,
    })),
  };
}

/** Returns why a subscriber may not publish this, or undefined if it may */
function checkSubscriberPublish(session: SubscriberSession, packet: { topic: string; retain: boolean; payload: Buffer | string }): string | undefined {
  if (session.account.role !== SubscriberRole.ADMIN) {
    return 'Subscriber clients are subscribe-only';
  }

  // Admin subscribers (role 1) can replace the list of all other subscribers. A refused list
  // is reported on SUBSCRIBER_STATS_TOPIC and does not end the session.
  if (packet.topic === SUBSCRIBER_LIST_TOPIC) {
    packet.retain = false;
    if (subscribers.replace(packet.payload.toString())) applySubscriberChanges();
    scheduleSubscriberStats();
    return undefined;
  }

  // Admin subscribers (role 1) can publish empty retained messages to delete them
  if (packet.retain && packet.payload.length === 0) {
    return undefined;
  }

  // Admin subscribers (role 1) can publish to serial/commands topics for remote serial access
  // Topic format: meshcore/{IATA}/{PUBLIC_KEY}/serial/commands
  if (packet.topic.endsWith('/serial/commands')) {
    const parts = packet.topic.split('/');
    // Basic format validation (real validation happens at meshcoretomqtt via JWT)
    const valid = parts.length === 5 && parts[0] === 'meshcore' && parts[3] === 'serial'
      && (/^[A-Z]{3}$/i.test(parts[1]) || parts[1].toLowerCase() === 'test')
      && /^[0-9A-Fa-f]{64}$/.test(parts[2]);
    return valid ? undefined : 'Invalid serial/commands topic format';
  }

  return 'Subscriber clients are subscribe-only';
}

/** Make open connections follow the new subscriber list */
function applySubscriberChanges(): void {
  for (const [username, conns] of subscriberActiveConnections) {
    const account = subscribers.get(username);
    let kept = 0;
    for (const stream of [...conns]) {
      const session = (stream.client as BrokerClient | undefined)?.session;
      if (session?.type !== ClientType.SUBSCRIBER) continue;
      if (account && kept < account.maxConnections && acceptsPassword(account, session.password)) {
        session.account = account;
        kept++;
        continue;
      }
      stream.closeReason ||= 'subscriber access changed';
      stream.closeDelayMs = 0;
      stream.destroy();
    }
  }
}

// Messages each publisher has left to send, shared by all its connections
const publishAllowances = new TokenBuckets(PUBLISH_RATE_PER_SECOND, PUBLISH_BURST);
// Messages each address has left to send, shared by all the publishers behind it
const addressAllowances = new TokenBuckets(addressLimits.publishRatePerIP, addressLimits.publishBurstPerIP);
// Public keys new to this broker that each address logged in with this hour
const newKeyLimiter = new NewKeyLimiter(addressLimits.newKeysPerIPPerHour);

/** Returns why this publish is refused, or undefined if it is accepted */
function checkPublisherPublish(
  session: PublisherSession,
  stream: WebSocketStream,
  packet: { topic: string; retain: boolean; qos: 0 | 1 | 2; payload: Buffer | string },
): string | undefined {
  // A sender that keeps going over its limit is disconnected. All the publishers behind
  // one address share that address's allowance.
  const address = rateLimitKey(stream.clientIP);
  if (!addressAllowances.spend(address)) {
    counters.addressLimited++;
    return `Publishing too fast from ${printable(address, 64)}: over ${addressAllowances.ratePerSecond}/s`
      + ` (burst ${addressAllowances.burst}) for all keys together (PUBLISH_RATE_PER_IP)`;
  }
  if (!publishAllowances.spend(session.publicKey)) {
    return 'Publishing too fast';
  }

  // Publishers' messages are a live feed and are never retained. A retained "offline"
  // will or an old status would otherwise reach the ingestor when it restarts.
  packet.retain = false;

  const payload = Buffer.isBuffer(packet.payload) ? packet.payload : Buffer.from(packet.payload);
  if (payload.length > publisherLimits.publishMaxBytes) {
    return `Payload too large (${payload.length} bytes, max ${publisherLimits.publishMaxBytes})`;
  }

  // Publishers use the same few topics over and over
  let checked = session.topics.get(packet.topic);
  if (!checked) {
    const result = checkPublishTopic(packet.topic, session.publicKey);
    if (typeof result === 'string') return result;
    checked = result;
    if (session.topics.size < MAX_CACHED_TOPICS) {
      session.topics.set(packet.topic, checked);
    }
  }
  packet.topic = checked.topic;

  // serial/responses - payload is a JWT string (3 base64url parts), not JSON
  if (checked.subtopic === 'serial/responses') {
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(payload.toString('utf-8'))) {
      return 'serial/responses payload must be a valid JWT';
    }
    if (abuseConfig.enforcementEnabled && abuseDetector.shouldSilencePacket(session)) {
      const silenced = Buffer.from(payload);
      packet.payload = silenced;
      silencedPayloads.add(silenced);
    }
    return undefined;
  }

  // Validate that the message contains origin_id matching the authenticated public key
  let message: any;
  try {
    message = JSON.parse(payload.toString('utf-8'));
  } catch {
    return 'Message is not valid JSON';
  }
  if (typeof message?.origin_id !== 'string') {
    return 'Message must contain origin_id field';
  }
  if (message.origin_id.toUpperCase() !== session.publicKey) {
    return 'origin_id must match authenticated public key';
  }

  // Track with abuse detector; enforce only when ABUSE_ENFORCEMENT_ENABLED=true
  const state = abuseDetector.getClientStats(session.publicKey)
    ?? abuseDetector.initializeClient(session.publicKey, `v1_${session.publicKey}`, stream.clientIP);
  const iataAllowed = abuseDetector.checkIataChange(state, checked.location);
  const packetAllowed = abuseDetector.recordPacket(state, payload, message);

  if (abuseConfig.enforcementEnabled && abuseDetector.shouldSilencePacket(session, !iataAllowed || !packetAllowed)) {
    const silenced = Buffer.from(payload);
    packet.payload = silenced;
    silencedPayloads.add(silenced);
  }

  publishInternal(session, checked.location, state);
  return undefined;
}

// Authorization handler (control topic access). Also called for last-will messages.
aedes.authorizePublish = (aedesClient, packet, callback) => {
  const client = aedesClient as unknown as BrokerClient | null;
  const session = client?.session;
  if (!client || !session) {
    callback(new Error('Not logged in'));
    return;
  }

  const requestedTopic = packet.topic;
  let refused: string | undefined;
  try {
    refused = session.type === ClientType.PUBLISHER
      ? checkPublisherPublish(session, client.conn, packet)
      : checkSubscriberPublish(session, packet);
  } catch (error) {
    refused = `Message could not be handled: ${printable((error as Error)?.message)}`;
  }

  if (refused) {
    counters.denied++;
    console.log(`${session.logPrefix} [AUTHZ] ✗ Publish denied -> ${printable(requestedTopic)} (${refused})`);
    callback(new Error(refused)); // Aedes ends the session
    return;
  }

  counters.received++;
  counters.receivedBytes += packet.payload.length;
  debug(() => `${session.logPrefix} [PUBLISH] ${packet.topic} (${packet.payload.length} bytes)`);
  callback(null);
};

aedes.authorizeSubscribe = (aedesClient, subscription, callback) => {
  const client = aedesClient as unknown as BrokerClient;
  const session = client.session;
  if (!session) {
    callback(new Error('Not logged in'));
    return;
  }

  const isPublisher = session.type === ClientType.PUBLISHER;
  const refused = checkSubscribeTopic(
    subscription.topic,
    isPublisher,
    isPublisher ? session.publicKey : undefined,
    isPublisher ? session.subscriptions : undefined,
  );
  if (refused) {
    console.log(`${session.logPrefix} [AUTHZ] ✗ Subscribe denied (${session.type}) -> ${printable(subscription.topic)} (${refused})`);
    callback(new Error(refused));
    return;
  }

  // Subscriber clients can subscribe to any filter that covers something they may receive, and
  // authorizeForward leaves out the rest. Other filters are refused in the SUBACK (0x80), which
  // keeps the connection and its other subscriptions.
  if (isPublisher) {
    session.subscriptions.add(subscription.topic);
  } else if (!maySubscribe(session.account, subscription.topic.split('/'))) {
    debug(() => `${session.logPrefix} [AUTHZ] ✗ Subscribe refused -> ${printable(subscription.topic)}`);
    callback(null, null);
    return;
  } else {
    session.subscriptions.add(subscription.topic);
    scheduleSubscriberStats();
    debug(() => `${session.logPrefix} [AUTHZ] ✓ Subscribe authorized -> ${printable(subscription.topic)}`);
  }
  callback(null, subscription);
};

// Track last seen status timestamp per publisher to prevent race conditions
const lastStatuses = new Map<string, { timestamp: number; receivedAt: number }>();

/** Returns true for a status older than one already seen (LWT race condition) */
function isStaleStatus(topic: string, message: any): boolean {
  const publicKey = topic.split('/')[2];
  const sentAt = message?.timestamp;
  const timestamp = typeof sentAt === 'string' || typeof sentAt === 'number' ? new Date(sentAt).getTime() : 0;
  // A device whose clock is far ahead must not make all its later statuses look old
  if (!publicKey || !timestamp || timestamp > Date.now() + STATUS_MEMORY_MS) return false;

  const last = lastStatuses.get(publicKey);
  if (last && timestamp < last.timestamp) {
    // This is a stale status message (probably a delayed LWT)
    debug(() => `[FILTER] Blocking stale status message for ${publicKey.substring(0, 8)} (${new Date(timestamp).toISOString()} < ${new Date(last.timestamp).toISOString()})`);
    return true;
  }
  lastStatuses.set(publicKey, { timestamp, receivedAt: Date.now() });
  return false;
}

// Fields that LIMITED subscribers (role 3) do not get
const STATUS_HIDDEN_FIELDS = ['stats', 'model', 'firmware_version'];
const PACKET_HIDDEN_FIELDS = ['SNR', 'RSSI', 'score'];

function withoutFields(message: any, fields: string[], original: Buffer): Buffer {
  if (!message || !fields.some(field => message[field] !== undefined)) return original;
  const filtered = { ...message };
  for (const field of fields) delete filtered[field];
  return Buffer.from(JSON.stringify(filtered));
}

/** What authorizeForward needs to know about one message, worked out once for all its receivers */
interface ForwardInfo {
  topic: string;
  levels: string[];
  payload: Buffer | string;
  adminOnly: boolean;
  hiddenFields?: string[];
  message?: any;
  stale: boolean;
  silenced: boolean;
  limitedPayload?: Buffer;
}

function getForwardInfo(topic: string, payload: Buffer | string): ForwardInfo {
  const silenced = Buffer.isBuffer(payload) && silencedPayloads.has(payload);
  const info: ForwardInfo = {
    topic,
    levels: topic.split('/'),
    payload,
    adminOnly: topic.startsWith('$SYS/') || topic.includes('/internal') || topic.includes('/serial/'),
    stale: false,
    silenced,
  };
  if (silenced) {
    return info;
  }
  const isStatus = topic.endsWith('/status');
  if (payload.length > 0 && (isStatus || topic.endsWith('/packets'))) {
    info.hiddenFields = isStatus ? STATUS_HIDDEN_FIELDS : PACKET_HIDDEN_FIELDS;
    if (isStatus) {
      info.message = parseMessage(payload);
      info.stale = isStaleStatus(topic, info.message);
    }
  }
  return info;
}

function parseMessage(payload: Buffer | string): any {
  try {
    return JSON.parse(payload.toString());
  } catch {
    return null; // Not JSON: pass it on as it is
  }
}

// Aedes asks about every receiver of a message in a row, so remembering one is enough
let lastForward: ForwardInfo | undefined;

// Authorization handler for forwarding messages to subscribers (filter sensitive data)
aedes.authorizeForward = (aedesClient, packet) => {
  const session = (aedesClient as unknown as BrokerClient).session;
  if (!session) {
    return null;
  }
  try {
    return getPacketForSession(session, packet);
  } catch (error) {
    debug(() => `[FILTER] Dropped a message on ${packet.topic}: ${printable((error as Error)?.message)}`);
    return null;
  }
};

/** The packet as this client may see it, or null if it may not */
function getPacketForSession(session: PublisherSession | SubscriberSession, packet: AedesPublishPacket): AedesPublishPacket | null {
  if (lastForward?.payload !== packet.payload || lastForward.topic !== packet.topic) {
    lastForward = getForwardInfo(packet.topic, packet.payload);
  }
  const info = lastForward;

  // Drop silenced messages and stale status messages. Subscriber lists are for the broker only.
  if (info.silenced || info.stale || info.topic === SUBSCRIBER_LIST_TOPIC) {
    return null;
  }

  if (session.type === ClientType.SUBSCRIBER && session.account.role !== SubscriberRole.ADMIN) {
    // Critical: /internal topics contain PII, /serial/* is remote access, $SYS/* is about the broker
    if (info.adminOnly) {
      return null;
    }
    if (!mayReceive(session.account, info.levels)) {
      return null;
    }
    if (session.account.role === SubscriberRole.LIMITED && info.hiddenFields) {
      info.limitedPayload ??= withoutFields(
        info.message === undefined ? parseMessage(packet.payload) : info.message,
        info.hiddenFields,
        packet.payload as Buffer,
      );
      if (info.limitedPayload !== packet.payload) {
        counters.delivered++;
        if (!info.topic.startsWith('$SYS/')) {
          session.messagesDelivered++;
        }
        return { ...packet, payload: info.limitedPayload } as AedesPublishPacket;
      }
    }
  }

  counters.delivered++;
  if (session.type === ClientType.SUBSCRIBER && !info.topic.startsWith('$SYS/')) {
    session.messagesDelivered++;
  }
  return packet;
}

// Event handlers
aedes.on('clientError', (aedesClient, err) => {
  const client = aedesClient as unknown as BrokerClient;
  client.conn.closeReason ||= err.message;
  if (err.message === 'client is reading too slowly') {
    counters.slowClients++;
  }
});

(aedes as EventEmitter).on('error', (error: Error) => {
  console.error('[BROKER] Internal error:', error);
});

aedes.on('keepaliveTimeout', (aedesClient) => {
  // Nobody is there to reconnect too quickly
  (aedesClient as unknown as BrokerClient).conn.closeDelayMs = 0;
});

aedes.on('subscribe', (subscriptions, aedesClient) => {
  const client = aedesClient as unknown as BrokerClient;
  if (client?.session?.type === ClientType.SUBSCRIBER) {
    debug(() => `${getClientLogPrefix(client)} [SUBSCRIBE] ${subscriptions.map(s => printable(s.topic)).join(', ')}`);
  }
});

aedes.on('unsubscribe', (unsubscriptions, aedesClient) => {
  const client = aedesClient as unknown as BrokerClient;
  if (client?.session) {
    for (const topic of unsubscriptions) {
      client.session.subscriptions.delete(topic);
    }
    if (client.session.type === ClientType.SUBSCRIBER) {
      scheduleSubscriberStats();
    }
  }
});

// Create HTTP server for WebSocket
const httpServer = createServer({ keepAlive: true, keepAliveInitialDelay: 60000 }, (req, res) => {
  // This is not a WebSocket upgrade request, redirect to analyzer
  res.writeHead(301, { 'Location': 'https://analyzer.letsmesh.net/' });
  res.end();
});

// Create WebSocket server
const wsServer = new WebSocketServer({ server: httpServer, maxPayload: MAX_MESSAGE_BYTES, perMessageDeflate: false });

const connectionsByAddress = new Map<string, number>();

wsServer.on('connection', (ws, req) => {
  const clientIP = getClientIP(req);

  // Handle WebSocket errors. The 'close' event follows.
  ws.on('error', (error) => {
    console.log(`[WEBSOCKET] Error from ${printable(clientIP, 64)}: ${error.message}`);
  });

  // Check if IP is blocked
  if (rateLimiter.isBlocked(clientIP)) {
    debug(() => `[RATE_LIMIT] Rejecting connection from blocked IP: ${printable(clientIP, 64)}`);
    // Terminate immediately without trying to send a close frame
    ws.terminate();
    return;
  }

  if (blocklist.hasAddress(clientIP)) {
    counters.blocked++;
    debug(() => `[BLOCKLIST] Rejecting connection from ${printable(clientIP, 64)}`);
    blocklistHits.record({ kind: 'connection', ip: clientIP, country: headerText(req.headers['cf-ipcountry']), userAgent: headerText(req.headers['user-agent']) });
    ws.terminate();
    return;
  }

  // Every address counts, the proxies' own included: a connection that a trusted proxy
  // does not name a client for (such as our own ingestor) counts against the proxy.
  const addressKey = rateLimitKey(clientIP);
  const open = connectionsByAddress.get(addressKey) || 0;
  if (open >= addressLimits.maxConnectionsPerIP) {
    debug(() => `[RATE_LIMIT] Too many connections from ${printable(clientIP, 64)}`);
    ws.terminate();
    return;
  }
  connectionsByAddress.set(addressKey, open + 1);
  ws.on('close', () => {
    const left = connectionsByAddress.get(addressKey)! - 1;
    if (left > 0) connectionsByAddress.set(addressKey, left);
    else connectionsByAddress.delete(addressKey);
  });

  const stream = new WebSocketStream(ws, clientIP);
  stream.country = headerText(req.headers['cf-ipcountry']);
  stream.userAgent = headerText(req.headers['user-agent']);
  streams.add(stream);

  ws.on('close', (code, reason) => {
    stream.closeReason ||= `connection closed, code ${code}${reason.length > 0 ? ` ${printable(reason.toString(), 64)}` : ''}`;
    // Never logged in - count as failed connection
    if (!stream.authenticated && !failureRecorded.has(stream)) {
      recordFailedLogin(stream);
    }
  });

  stream.once('close', () => {
    streams.delete(stream);
    const client = stream.client as BrokerClient | undefined;
    const seconds = Math.round((Date.now() - stream.connectedAt) / 1000);
    const reason = stream.closeReason || (client?._disconnected ? 'client disconnected' : 'session ended');
    const line = `${getClientLogPrefix(client)} [CLIENT] Disconnected after ${seconds}s (${reason})`;
    if (blocklisted.has(stream)) debug(() => line);
    else console.log(line);
  });

  // Pass the stream to Aedes
  aedes.handle(stream);
});

httpServer.listen(WS_PORT, HOST, () => {
  console.log('╔════════════════════════════════════════════════════════════╗');
  console.log('║         MeshCore MQTT Broker (WebSocket)                  ║');
  console.log('╚════════════════════════════════════════════════════════════╝');
  console.log(`WebSocket MQTT listening on: ws://${HOST}:${WS_PORT}`);
  console.log('');
  console.log('Authentication Modes:');
  console.log(`  1. Subscribers (Subscribe-only): ${envSubscribers.size} user(s) configured`);
  console.log('     Usernames:', Array.from(envSubscribers.keys()).join(', '));
  console.log('');
  console.log('  2. Publishers (Publish-only):');
  console.log('     Username: v1_{PUBLIC_KEY}');
  console.log('     Password: JWT token signed with Ed25519 private key');
  console.log('     Validation:');
  console.log('       - origin_id must match authenticated public key');
  if (EXPECTED_AUDIENCE) {
    console.log(`       - Token audience must be: ${EXPECTED_AUDIENCE}`);
  }
  console.log('');
  console.log('Limits per client address (IPv6 per /64):');
  console.log(`  connections: ${addressLimits.maxConnectionsPerIP} (per public key: ${publisherLimits.maxConnectionsPerKey})`);
  console.log(`  publish rate, all keys together: ${addressLimits.publishRatePerIP > 0 ? `${addressLimits.publishRatePerIP}/s, burst ${addressLimits.publishBurstPerIP}` : 'off'}`);
  console.log(`  publish payload max bytes: ${publisherLimits.publishMaxBytes}`);
  console.log(`  new public keys per hour: ${addressLimits.newKeysPerIPPerHour > 0 ? addressLimits.newKeysPerIPPerHour : 'off'}`);
  console.log('');
  console.log('Ready to accept connections...');
});

/** A request header as one bounded string */
function headerText(value: string | string[] | undefined): string | undefined {
  const text = Array.isArray(value) ? value[0] : value;
  return text ? text.slice(0, 200) : undefined;
}

/** Close the connections of clients the blocklist now covers, and clear retained /internal for blocked keys */
function disconnectBlocked(): void {
  let closed = 0;
  for (const stream of streams) {
    const session = (stream.client as BrokerClient | undefined)?.session;
    const keyBlocked = session?.type === ClientType.PUBLISHER && blocklist.hasKey(session.publicKey);
    if (!keyBlocked && !blocklist.hasAddress(stream.clientIP)) continue;
    if (keyBlocked) {
      deleteInternalRetained(session.publicKey);
    }
    debug(() => `${getClientLogPrefix(stream.client)} [BLOCKLIST] Disconnecting (${keyBlocked ? 'public key' : 'address'} is in the blocklist)`);
    blocklistHits.record({ kind: 'disconnected', key: session?.type === ClientType.PUBLISHER ? session.publicKey : undefined, ip: stream.clientIP, country: stream.country, userAgent: stream.userAgent });
    if (stream.client) stream.client.will = null;
    failureRecorded.add(stream);
    blocklisted.add(stream);
    stream.closeReason ||= 'blocklist';
    stream.closeDelayMs = 0;
    stream.destroy();
    counters.blocked++;
    closed++;
  }
  purgeBlockedRetained(internalTopics, key => blocklist.hasKey(key), topic => store.deleteRetained(topic));
  if (closed > 0) console.log(`[BLOCKLIST] Disconnected ${closed} client${closed === 1 ? '' : 's'}`);
}

blocklist.start(disconnectBlocked);

// Housekeeping and a status line once a minute
const loopDelay = monitorEventLoopDelay({ resolution: 20 });
loopDelay.enable();
let lastCpu = process.cpuUsage();
let lastMaintenance = Date.now();

const maintenance = setInterval(() => {
  rateLimiter.prune();

  publishAllowances.prune();
  addressAllowances.prune();
  newKeyLimiter.prune();
  publisherActiveConnections.pruneEvictionLogs();
  for (const [publicKey, { receivedAt }] of lastStatuses) {
    if (Date.now() - receivedAt > STATUS_MEMORY_MS) lastStatuses.delete(publicKey);
  }

  // Optionally disconnect publisher sessions whose login token has expired (DISCONNECT_EXPIRED_SESSIONS=true)
  disconnectExpiredPublishers(streams, Math.floor(Date.now() / 1000), mqttConfig.disconnectExpiredSessions);

  const seconds = (Date.now() - lastMaintenance) / 1000;
  lastMaintenance = Date.now();
  const cpu = process.cpuUsage(lastCpu);
  lastCpu = process.cpuUsage();
  const memory = process.memoryUsage();
  const perSecond = (count: number) => (count / seconds).toFixed(1);
  const mb = (bytes: number) => `${Math.round(bytes / MB)}MB`;
  const subscriberCount = [...subscriberActiveConnections.values()].reduce((sum, conns) => sum + conns.size, 0);
  const publishers = [...streams].filter(stream => stream.authenticated).length - subscriberCount;

  console.log(
    `[STATS] publishers=${publishers} subscribers=${subscriberCount} sockets=${wsServer.clients.size}`
    + ` in=${perSecond(counters.received)}/s (${perSecond(counters.receivedBytes / KB)}KB/s) out=${perSecond(counters.delivered)}/s`
    + ` denied=${counters.denied} logins=${counters.logins} failedLogins=${counters.failedLogins} slowClients=${counters.slowClients}`
    + ` addressLimited=${counters.addressLimited} newKeysRefused=${counters.newKeysRefused} clockAhead=${counters.clockAhead} blocked=${counters.blocked}`
    + ` tracked=${abuseDetector.trackedClients} retained=${store.retainedCount}`
    + ` cpu=${((cpu.user + cpu.system) / 10000 / seconds).toFixed(1)}% rss=${mb(memory.rss)} heap=${mb(memory.heapUsed)} buffers=${mb(memory.arrayBuffers)}`
    + ` maxPause=${Math.round(loopDelay.max / 1e6)}ms`
  );
  loopDelay.reset();
  for (const key of Object.keys(counters) as (keyof typeof counters)[]) counters[key] = 0;
}, MAINTENANCE_INTERVAL_MS);

let subscriberStatsTimer: NodeJS.Timeout | undefined;

function publishSubscriberStats(): void {
  clearTimeout(subscriberStatsTimer);
  subscriberStatsTimer = undefined;
  if (shuttingDown) return;

  const now = Date.now();
  const connections = [];
  for (const activeConns of subscriberActiveConnections.values()) {
    for (const stream of activeConns) {
      const client = stream.client as BrokerClient | undefined;
      const session = client?.session;
      if (!client || session?.type !== ClientType.SUBSCRIBER) continue;
      connections.push({
        clientId: client.id,
        username: session.username,
        role: session.account.role,
        connectedAt: stream.connectedAt,
        bytesReceived: stream.bytesReceived,
        bytesSent: stream.bytesSent,
        messagesDelivered: session.messagesDelivered,
        subscriptions: Array.from(session.subscriptions),
      });
    }
  }

  aedes.publish({
    cmd: 'publish',
    topic: SUBSCRIBER_STATS_TOPIC,
    payload: Buffer.from(JSON.stringify({ timestamp: now, connections, list: { version: subscribers.version, error: subscribers.error } })),
    qos: 0,
    dup: false,
    retain: false,
  }, (err) => {
    if (err) {
      console.error('[BROKER] Failed to publish subscriber stats:', err);
    }
  });
}

function scheduleSubscriberStats(): void {
  if (shuttingDown || subscriberStatsTimer) return;
  subscriberStatsTimer = setTimeout(publishSubscriberStats, SUBSCRIBER_STATS_DEBOUNCE_MS);
  subscriberStatsTimer.unref();
}

const subscriberStats = setInterval(publishSubscriberStats, SUBSCRIBER_STATS_INTERVAL_MS);

// Graceful shutdown
let shuttingDown = false;
function closeForShutdown(stream: WebSocketStream): void {
  // Publishers are about to reconnect, so do not announce them all as offline
  if (stream.client) stream.client.will = null;
  stream.closeReason ||= 'broker shutting down';
  stream.closeDelayMs = 0;
  stream.destroy();
}

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log('\n[SHUTDOWN] Closing MQTT broker...');
  clearInterval(handOver);
  clearInterval(maintenance);
  clearInterval(subscriberStats);
  clearTimeout(subscriberStatsTimer);
  blocklist.stop();
  abuseDetector.shutdown();
  if (httpServer.listening) httpServer.close();
  for (const stream of streams) closeForShutdown(stream);
  console.log('[SHUTDOWN] Broker closed');
  setTimeout(() => process.exit(0), 500);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

let handOver: NodeJS.Timeout | undefined;
let handingOver = false;
/**
 * SIGUSR2: another broker takes over. Nobody new gets in, publishers leave evenly over HAND_OVER_SECONDS, subscribers at the end, as they need to hear
 * the publishers that are still here. The program stays, empty, until SIGTERM. A second SIGUSR2 takes it back: whoever is still here stays, and it listens again.
 * A signal of its own, so that an ordinary stop is as quick as ever.
 */
function toggleHandOver(): void {
  if (shuttingDown) return;
  if (handingOver) {
    clearInterval(handOver);
    handingOver = false;
    httpServer.listen(WS_PORT, HOST);
    console.log(`[HAND-OVER] Taken back, ${streams.size} clients stayed`);
    return;
  }
  handingOver = true;
  httpServer.close();
  const isSubscriber = (stream: WebSocketStream) => (stream.client as BrokerClient | undefined)?.session?.type === ClientType.SUBSCRIBER;
  const leaving = [...streams].filter(stream => !isSubscriber(stream));
  const total = leaving.length;
  const startedAt = Date.now();
  console.log(`[HAND-OVER] ${total} publishers leave over ${mqttConfig.handOverSeconds}s`);
  handOver = setInterval(() => {
    const elapsed = (Date.now() - startedAt) / (mqttConfig.handOverSeconds * 1000);
    // How many may still be here by now; those that left by themselves count as well
    const due = Math.min(total, Math.ceil(total * elapsed)) - (total - leaving.length);
    for (const stream of leaving.splice(0, Math.max(0, due))) {
      if (streams.has(stream)) closeForShutdown(stream);
    }
    if (elapsed < 1) return;
    clearInterval(handOver);
    for (const stream of streams) closeForShutdown(stream);
    console.log('[HAND-OVER] Everybody has left');
  }, 100);
}
process.on('SIGUSR2', toggleHandOver);
