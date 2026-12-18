import { hash } from 'node:crypto';
import { setImmediate as nextTurn } from 'node:timers/promises';
import Database from 'better-sqlite3';
import { debug } from './log.js';

// Cap the per-client anomaly log. Without a bound, chronically noisy clients
// accumulate multi-MB logs that the synchronous 5-minute save cycle must
// JSON.stringify, stalling the event loop long enough to flap subscriber
// keepalives. anomalyCount (a counter) still tracks the lifetime total.
const MAX_STORED_ANOMALIES = 100;

// The peak rate is measured over 10 seconds and resets after a quiet hour.
// Only the timestamps inside the 10 seconds are kept.
const RATE_SAMPLE_MS = 10000;
const PEAK_RATE_RESET_MS = 3600000;
// Defensive bound on the per-client timestamp array
const MAX_RATE_SAMPLES = 10000;

// Most clients to track at once. Beyond this the longest idle ones make room.
const MAX_TRACKED_CLIENTS = 50000;

// Rows written per transaction, so a save never holds the event loop for long
const SAVE_BATCH_SIZE = 100;

// With enforcement off, how often to log that a client would have been muted
const WOULD_MUTE_LOG_INTERVAL_MS = 3600000;

// ============================================================================
// Type Definitions
// ============================================================================

export interface ClientTrustState {
  // Identity
  publicKey: string;
  username: string;
  connectedAt: number;
  
  // Network tracking
  recentIPs: {
    ip: string;
    firstSeen: number;
    lastSeen: number;
    connectionCount: number;
  }[];
  
  // Status
  status: 'allowed' | 'muted' | 'would_mute';
  mutedAt?: number;
  muteReason?: string;
  wouldMuteLoggedAt?: number;   // Not persisted
  
  // Rate limiting (leaky bucket)
  tokenBucket: {
    tokens: number;
    lastRefill: number;
    capacity: number;
    refillRate: number;
  };
  
  // Duplicate detection
  recentPacketHashes: {
    hash: string;
    timestamp: number;
    count: number;              // How many times this packet was seen
  }[];
  duplicateCount: number;       // Total duplicates seen (lifetime)
  duplicateRateWindow: {        // Track duplicate rate over time
    totalPackets: number;
    duplicatePackets: number;
    windowStart: number;
    windowMs: number;           // 5 minutes
  };
  
  // Counters (lifetime)
  totalPacketsReceived: number;
  totalPacketsSilenced: number;
  totalPacketsRelayed: number;
  
  // Behavioral metrics
  uniqueTopics: Set<string>;
  topicHistory: {
    topic: string;
    timestamp: number;
  }[];
  
  // IATA location tracking
  iataHistory: {
    iata: string;
    firstSeen: number;
    lastSeen: number;
  }[];
  currentIata?: string;
  iataChangeCount24h: number;
  
  // Clock tracking
  clockTracking: {
    version: number;                  // Schema version for clock tracking (increment to reset)
    estimatedOffset?: number;
    lastDeviceTimestamp?: number;
    lastBrokerTimestamp?: number;
    erraticJumps: {
      from: number;
      to: number;
      offsetChange: number;
      timestamp: number;
    }[];
  };
  
  // Anomaly tracking
  anomalyCount: number;
  anomalies: {
    type: string;
    details: string;
    timestamp: number;
  }[];
  
  // Performance/debugging
  lastPacketAt: number;
  avgPacketSize: number;
  peakRateObserved: number;
  peakRateWindow: {
    version: number;             // Schema version (increment to reset)
    packets: number[];
    windowMs: number;
  };
}

export interface AbuseConfig {
  // Duplicate detection
  duplicateWindowSize: number;
  duplicateWindowMs: number;
  duplicateThreshold: number;
  maxDuplicatesPerPacket: number;    // Allow N copies of same packet (repeaters)
  duplicateRateThreshold: number;    // Max % of packets that can be duplicates (0-1)
  duplicateRateWindowMs: number;     // Window to measure duplicate rate (5 min)
  
  // Rate limiting
  bucketCapacity: number;
  bucketRefillRate: number;
  
  // Anomaly detection
  maxPacketSize: number;
  maxTopicsPerDay: number;
  anomalyThreshold: number;
  
  // IATA change detection
  maxIataChanges24h: number;
  
  // Topic tracking
  topicHistorySize: number;
  topicHistoryWindowMs: number;
  
  // Persistence
  persistencePath: string;
  persistenceIntervalMs: number;
  // Trust state is retained only for clients active within this window; older state is
  // evicted from memory and disk on each save so the store stays bounded by active clients.
  stateRetentionMs: number;

  // Enforcement
  enforcementEnabled: boolean;
}

interface SerializedTrustState {
  publicKey: string;
  username: string;
  connectedAt: number;
  recentIPs: {
    ip: string;
    firstSeen: number;
    lastSeen: number;
    connectionCount: number;
  }[];
  status: 'allowed' | 'muted' | 'would_mute';
  mutedAt?: number;
  muteReason?: string;
  tokenBucket: {
    tokens: number;
    lastRefill: number;
    capacity: number;
    refillRate: number;
  };
  recentPacketHashes: {
    hash: string;
    timestamp: number;
    count: number;
  }[];
  duplicateCount: number;
  duplicateRateWindow: {
    totalPackets: number;
    duplicatePackets: number;
    windowStart: number;
    windowMs: number;
  };
  totalPacketsReceived: number;
  totalPacketsSilenced: number;
  totalPacketsRelayed: number;
  uniqueTopics: string[];
  topicHistory: { topic: string; timestamp: number }[];
  iataHistory: { iata: string; firstSeen: number; lastSeen: number }[];
  currentIata?: string;
  iataChangeCount24h: number;
  clockTracking: {
    version: number;
    estimatedOffset?: number;
    lastDeviceTimestamp?: number;
    lastBrokerTimestamp?: number;
    erraticJumps: { from: number; to: number; offsetChange: number; timestamp: number }[];
  };
  anomalyCount: number;
  anomalies: { type: string; details: string; timestamp: number }[];
  lastPacketAt: number;
  avgPacketSize: number;
  peakRateObserved: number;
  peakRateWindow: {
    version: number;
    packets: number[];
    windowMs: number;
  };
}

// ============================================================================
// Abuse Detector Class
// ============================================================================

export class AbuseDetector {
  private config: AbuseConfig;
  private clients: Map<string, ClientTrustState> = new Map();
  private db: Database.Database;
  private persistenceInterval?: NodeJS.Timeout;
  // Clients whose state changed since the last save
  private unsaved = new Set<string>();
  private saving = false;
  private writeAheadLog = false;
  
  // Global stats
  private stats = {
    totalClientsConnected: 0,
    totalClientsMuted: 0,
    totalPacketsSilenced: 0,
  };

  constructor(config: AbuseConfig, private readonly onEvict: (publicKey: string) => void = () => {}) {
    this.config = config;
    
    // Initialize SQLite database
    this.db = new Database(config.persistencePath);
    this.initDatabase();
    this.loadFromDatabase();
    
    // Start periodic persistence
    this.persistenceInterval = setInterval(() => {
      this.saveToDatabase().catch(error => {
        console.error('[ABUSE] Failed to save trust states:', error);
      });
    }, config.persistenceIntervalMs);
    
    console.log(`[ABUSE] Initialized with persistence at: ${config.persistencePath}`);
  }

  // Write-ahead logging turns a save into sequential writes. Switching to it fails while
  // another process has the file open, as during a deploy, so each save tries again.
  private enableWriteAheadLog(): void {
    if (this.writeAheadLog) return;
    try {
      this.writeAheadLog = this.db.pragma('journal_mode = WAL', { simple: true }) === 'wal';
    } catch {
      // Still in use elsewhere
    }
  }

  private initDatabase(): void {
    this.db.pragma('busy_timeout = 5000');
    this.enableWriteAheadLog();
    this.db.pragma('synchronous = NORMAL');

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS trust_states (
        public_key TEXT PRIMARY KEY,
        state_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `);
    
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_updated_at ON trust_states(updated_at)
    `);

    // SQLite keeps freed pages in the file. Give them back once they are most of it.
    const pages = this.db.pragma('page_count', { simple: true }) as number;
    const freePages = this.db.pragma('freelist_count', { simple: true }) as number;
    if (pages > 5000 && freePages > pages / 2) {
      try {
        this.db.exec('VACUUM');
      } catch (error) {
        console.error('[ABUSE] Could not compact the database:', error);
      }
    }
  }

  private loadFromDatabase(): void {
    // Only load state for clients active within the retention window, and iterate rather than
    // materialising the whole table, so a large historical DB can never exhaust the heap on load.
    const cutoff = Date.now() - this.config.stateRetentionMs;
    const stmt = this.db.prepare('SELECT public_key, state_json FROM trust_states WHERE updated_at >= ?');

    let loaded = 0;
    for (const row of stmt.iterate(cutoff) as Iterable<{ public_key: string; state_json: string }>) {
      try {
        const serialized: SerializedTrustState = JSON.parse(row.state_json);
        const state = this.deserializeTrustState(serialized);
        this.clients.set(row.public_key, state);
        loaded++;

        if (state.status === 'muted') {
          this.stats.totalClientsMuted++;
        }
      } catch (error) {
        console.error(`[ABUSE] Failed to load trust state for ${row.public_key}:`, error);
      }
    }

    console.log(`[ABUSE] Loaded ${loaded} trust states from database`);
  }

  private evict(publicKey: string): void {
    this.clients.delete(publicKey);
    this.unsaved.delete(publicKey);
    this.onEvict(publicKey);
  }

  private evictIdleClients(cutoff: number): number {
    let evicted = 0;
    for (const [publicKey, state] of this.clients) {
      if (state.lastPacketAt < cutoff) {
        this.evict(publicKey);
        evicted++;
      }
    }
    return evicted;
  }

  private evictLeastRecent(count: number): void {
    const oldest = [...this.clients.values()].sort((a, b) => a.lastPacketAt - b.lastPacketAt).slice(0, count);
    const remove = this.db.prepare('DELETE FROM trust_states WHERE public_key = ?');
    this.db.transaction(() => {
      for (const { publicKey } of oldest) {
        this.evict(publicKey);
        remove.run(publicKey);
      }
    })();
    console.log(`[ABUSE] Tracking ${MAX_TRACKED_CLIENTS} clients, forgot the ${oldest.length} longest idle`);
  }

  private saveRows(publicKeys: string[]): void {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO trust_states (public_key, state_json, updated_at)
      VALUES (?, ?, ?)
    `);
    this.db.transaction(() => {
      for (const publicKey of publicKeys) {
        const state = this.clients.get(publicKey);
        if (!state) continue;
        // Persist the client's real last-activity time as updated_at so retention (load filter
        // and the delete below) is driven by activity, not by when the row was last written.
        stmt.run(publicKey, JSON.stringify(this.serializeTrustState(state)), state.lastPacketAt);
      }
    })();
  }

  // Evict clients idle beyond the retention window from memory and disk so the store stays
  // bounded by active clients rather than every client ever seen, then write what changed.
  private async saveToDatabase(): Promise<void> {
    if (this.saving) return;
    this.saving = true;
    try {
      this.enableWriteAheadLog();
      const cutoff = Date.now() - this.config.stateRetentionMs;
      const evicted = this.evictIdleClients(cutoff);
      this.db.prepare('DELETE FROM trust_states WHERE updated_at < ?').run(cutoff);

      const publicKeys = [...this.unsaved];
      for (let i = 0; i < publicKeys.length; i += SAVE_BATCH_SIZE) {
        const batch = publicKeys.slice(i, i + SAVE_BATCH_SIZE);
        this.saveRows(batch);
        batch.forEach(publicKey => this.unsaved.delete(publicKey));
        await nextTurn();
        if (!this.db.open) return; // Shut down meanwhile, which saved the rest
      }

      if (publicKeys.length > 0 || evicted > 0) {
        console.log(`[ABUSE] Saved ${publicKeys.length} trust states to database (evicted ${evicted} stale)`);
      }
    } finally {
      this.saving = false;
    }
  }

  private serializeTrustState(state: ClientTrustState): SerializedTrustState {
    return {
      publicKey: state.publicKey,
      username: state.username,
      connectedAt: state.connectedAt,
      recentIPs: state.recentIPs,
      status: state.status,
      mutedAt: state.mutedAt,
      muteReason: state.muteReason,
      tokenBucket: state.tokenBucket,
      recentPacketHashes: [], // Only useful for a few minutes, so not worth writing
      duplicateCount: state.duplicateCount,
      duplicateRateWindow: state.duplicateRateWindow,
      totalPacketsReceived: state.totalPacketsReceived,
      totalPacketsSilenced: state.totalPacketsSilenced,
      totalPacketsRelayed: state.totalPacketsRelayed,
      uniqueTopics: Array.from(state.uniqueTopics),
      topicHistory: state.topicHistory,
      iataHistory: state.iataHistory,
      currentIata: state.currentIata,
      iataChangeCount24h: state.iataChangeCount24h,
      clockTracking: state.clockTracking,
      anomalyCount: state.anomalyCount,
      anomalies: state.anomalies,
      lastPacketAt: state.lastPacketAt,
      avgPacketSize: state.avgPacketSize,
      peakRateObserved: state.peakRateObserved,
      peakRateWindow: state.peakRateWindow,
    };
  }

  private deserializeTrustState(serialized: SerializedTrustState): ClientTrustState {
    const state = {
      ...serialized,
      uniqueTopics: new Set(serialized.uniqueTopics),
    };
    
    // Initialize duplicateRateWindow if missing
    if (!state.duplicateRateWindow) {
      state.duplicateRateWindow = {
        totalPackets: 0,
        duplicatePackets: 0,
        windowStart: Date.now(),
        windowMs: 300000, // 5 minutes
      };
    }
    
    // Initialize peakRateWindow if missing
    if (!state.peakRateWindow || !state.peakRateWindow.version || state.peakRateWindow.version < 1) {
      state.peakRateWindow = {
        version: 2,
        packets: [],
        windowMs: RATE_SAMPLE_MS,
      };
      state.peakRateObserved = 0; // Reset bad old values
    }

    // Older versions stored up to an hour or more of timestamps and packet hashes,
    // which was most of the persisted state. Drop them and write the row back.
    if (state.peakRateWindow.packets.length > 0 || state.recentPacketHashes.length > 0) {
      state.peakRateWindow.packets = [];
      state.recentPacketHashes = [];
      this.unsaved.add(state.publicKey);
    }
    state.peakRateWindow.version = 2;
    state.peakRateWindow.windowMs = RATE_SAMPLE_MS;

    // Reset clock tracking if version is old or missing
    if (!state.clockTracking.version || state.clockTracking.version < 1) {
      state.clockTracking = {
        version: 1,
        erraticJumps: [],
      };
      state.anomalyCount = 0;
      state.anomalies = [];
    }

    // Trim anomaly logs persisted before the cap existed (multi-MB rows made
    // the synchronous save cycle stall the event loop)
    if (state.anomalies.length > MAX_STORED_ANOMALIES) {
      state.anomalies = state.anomalies.slice(-MAX_STORED_ANOMALIES);
    }

    return state;
  }

  public shutdown(): void {
    console.log('[ABUSE] Shutting down, saving final state...');
    if (this.persistenceInterval) {
      clearInterval(this.persistenceInterval);
    }

    try {
      this.saveRows([...this.unsaved]);
      this.unsaved.clear();
    } catch (error) {
      console.error('[ABUSE] Failed to save trust states:', error);
    }
    this.db.close();
    console.log('[ABUSE] Shutdown complete');
  }

  // ============================================================================
  // Client Management
  // ============================================================================

  /** Record a new connection of a client that is already tracked */
  public recordConnection(publicKey: string, clientIP?: string): void {
    const existing = this.clients.get(publicKey);
    if (!existing) return;
    existing.connectedAt = Date.now();
    if (clientIP) {
      this.recordIP(existing, clientIP);
    }
    this.unsaved.add(publicKey);
  }

  /** Start tracking a client */
  public initializeClient(publicKey: string, username: string, clientIP?: string): ClientTrustState {
    if (this.clients.size >= MAX_TRACKED_CLIENTS) {
      this.evictLeastRecent(MAX_TRACKED_CLIENTS / 20);
    }

    const state: ClientTrustState = {
      publicKey,
      username,
      connectedAt: Date.now(),
      recentIPs: [],
      status: 'allowed',
      tokenBucket: {
        tokens: this.config.bucketCapacity,
        lastRefill: Date.now(),
        capacity: this.config.bucketCapacity,
        refillRate: this.config.bucketRefillRate,
      },
      recentPacketHashes: [],
      duplicateCount: 0,
      duplicateRateWindow: {
        totalPackets: 0,
        duplicatePackets: 0,
        windowStart: Date.now(),
        windowMs: this.config.duplicateRateWindowMs,
      },
      totalPacketsReceived: 0,
      totalPacketsSilenced: 0,
      totalPacketsRelayed: 0,
      uniqueTopics: new Set(),
      topicHistory: [],
      iataHistory: [],
      iataChangeCount24h: 0,
      clockTracking: {
        version: 1,
        erraticJumps: [],
      },
      anomalyCount: 0,
      anomalies: [],
      lastPacketAt: Date.now(),
      avgPacketSize: 0,
      peakRateObserved: 0,
      peakRateWindow: {
        version: 2,
        packets: [],
        windowMs: RATE_SAMPLE_MS,
      },
    };

    this.clients.set(publicKey, state);
    this.stats.totalClientsConnected++;
    
    // Record initial IP
    if (clientIP) {
      this.recordIP(state, clientIP);
    }
    
    debug(() => `[ABUSE] [${publicKey.substring(0, 8)}] Initialized trust tracking`);
    return state;
  }

  public get trackedClients(): number {
    return this.clients.size;
  }

  private recordIP(state: ClientTrustState, ip: string): void {
    const now = Date.now();
    const existing = state.recentIPs.find(entry => entry.ip === ip);
    
    if (existing) {
      existing.lastSeen = now;
      existing.connectionCount++;
    } else {
      state.recentIPs.push({
        ip,
        firstSeen: now,
        lastSeen: now,
        connectionCount: 1,
      });
      
      // Keep only most recent 100 IPs
      if (state.recentIPs.length > 100) {
        // Sort by lastSeen desc and keep top 100
        state.recentIPs.sort((a, b) => b.lastSeen - a.lastSeen);
        state.recentIPs = state.recentIPs.slice(0, 100);
      }
    }
  }

  public getClientStats(publicKey: string): ClientTrustState | undefined {
    return this.clients.get(publicKey);
  }

  public getAllStats() {
    return {
      ...this.stats,
      clients: Array.from(this.clients.entries()).map(([key, state]) => ({
        publicKey: key,
        status: state.status,
        totalPacketsReceived: state.totalPacketsReceived,
        totalPacketsSilenced: state.totalPacketsSilenced,
        duplicateCount: state.duplicateCount,
        anomalyCount: state.anomalyCount,
      })),
    };
  }

  // ============================================================================
  // Packet Processing
  // ============================================================================

  /** @param message the parsed JSON of `payload` */
  public recordPacket(state: ClientTrustState, payload: Buffer, message: any): boolean {
    const publicKey = state.publicKey;
    const now = Date.now();
    const quietMs = now - state.lastPacketAt;
    state.totalPacketsReceived++;
    state.lastPacketAt = now;
    this.unsaved.add(publicKey);

    // Update average packet size
    const payloadSize = payload.length;
    if (state.avgPacketSize === 0) {
      state.avgPacketSize = payloadSize;
    } else {
      state.avgPacketSize = state.avgPacketSize * 0.9 + payloadSize * 0.1;
    }
    
    // Current rate (packets in the last 10 seconds). Timestamps are in order.
    const samples = state.peakRateWindow.packets;
    samples.push(now);
    let expired = 0;
    while (samples[expired] <= now - RATE_SAMPLE_MS) expired++;
    expired = Math.max(expired, samples.length - MAX_RATE_SAMPLES);
    if (expired > 0) samples.splice(0, expired);
    const currentRate = samples.length / (RATE_SAMPLE_MS / 1000); // packets per second
    
    // Let the peak decay after an hour without packets
    if (quietMs > PEAK_RATE_RESET_MS || currentRate > state.peakRateObserved) {
      state.peakRateObserved = currentRate;
    }

    // Check packet size based on raw LoRa packet data
    if (typeof message.raw === 'string') {
      // raw is hex string, so divide by 2 to get actual byte size
      const rawByteSize = message.raw.length / 2;
      
      // LoRa max packet size is ~255 bytes, anything beyond is suspicious
      if (rawByteSize > this.config.maxPacketSize) {
        this.recordAnomaly(state, 'packet_size', `Raw packet size ${rawByteSize} bytes exceeds limit ${this.config.maxPacketSize}`);
      }
    }

    // Check rate limit
    if (!this.checkRateLimit(state)) {
      debug(() => `[ABUSE] [${publicKey.substring(0, 8)}] Rate limit exceeded`);
      this.muteClient(state, 'rate_limit_exceeded');
      return false;
    }

    // Check for duplicates
    if (!this.checkDuplicates(state, payload)) {
      debug(() => `[ABUSE] [${publicKey.substring(0, 8)}] Duplicate packet detected`);
      return false;
    }

    return true;
  }

  public shouldSilencePacket(client: { publicKey: string }, rejected = false): boolean {
    if (!this.config.enforcementEnabled) {
      return false;
    }

    const publicKey = client.publicKey;
    const state = this.clients.get(publicKey);

    if (!state) {
      return false;
    }

    if (state.status === 'muted' || rejected) {
      state.totalPacketsSilenced++;
      this.stats.totalPacketsSilenced++;
      this.unsaved.add(publicKey);
      return true;
    }

    return false;
  }

  // ============================================================================
  // Detection Methods
  // ============================================================================

  public checkDuplicates(state: ClientTrustState, payload: Buffer): boolean {
    const packetHash = hash('sha256', payload, 'base64').slice(0, 22);
    const now = Date.now();

    // Clean old hashes (outside window)
    state.recentPacketHashes = state.recentPacketHashes.filter(
      item => now - item.timestamp < this.config.duplicateWindowMs
    );

    // Check if hash exists
    const existingHash = state.recentPacketHashes.find(item => item.hash === packetHash);
    
    // Reset duplicate rate window if expired
    if (now - state.duplicateRateWindow.windowStart > state.duplicateRateWindow.windowMs) {
      state.duplicateRateWindow.totalPackets = 0;
      state.duplicateRateWindow.duplicatePackets = 0;
      state.duplicateRateWindow.windowStart = now;
    }
    
    // Track total packets in window
    state.duplicateRateWindow.totalPackets++;
    
    if (existingHash) {
      existingHash.count++;
      existingHash.timestamp = now; // Update last seen
      state.duplicateCount++;
      state.duplicateRateWindow.duplicatePackets++;
      
      // Check 1: Too many copies of this specific packet
      if (existingHash.count > this.config.maxDuplicatesPerPacket) {
        this.recordAnomaly(
          state,
          'excessive_packet_copies',
          `Packet seen ${existingHash.count} times (max: ${this.config.maxDuplicatesPerPacket})`
        );
        
        if (state.anomalyCount >= this.config.anomalyThreshold) {
          this.muteClient(state, `anomaly_threshold_exceeded (${state.anomalyCount} anomalies)`);
        }
        
        return false; // Reject this copy
      }
      
      // Check 2: Overall duplicate rate too high
      if (state.duplicateRateWindow.totalPackets >= 20) { // Need at least 20 packets to judge
        const duplicateRate = state.duplicateRateWindow.duplicatePackets / state.duplicateRateWindow.totalPackets;
        
        if (duplicateRate > this.config.duplicateRateThreshold) {
          this.recordAnomaly(
            state,
            'high_duplicate_rate',
            `${Math.round(duplicateRate * 100)}% duplicates in last ${state.duplicateRateWindow.windowMs / 60000} min (max: ${this.config.duplicateRateThreshold * 100}%)`
          );
          
          if (state.anomalyCount >= this.config.anomalyThreshold) {
            this.muteClient(state, `anomaly_threshold_exceeded (${state.anomalyCount} anomalies)`);
          }
          
          return false;
        }
      }
      
      // Duplicate, but within acceptable limits
      return true;
    }

    // New unique packet - add to tracking
    state.recentPacketHashes.push({ hash: packetHash, timestamp: now, count: 1 });
    
    // Limit size
    if (state.recentPacketHashes.length > this.config.duplicateWindowSize) {
      state.recentPacketHashes.shift();
    }

    return true;
  }

  public checkRateLimit(state: ClientTrustState): boolean {
    const now = Date.now();
    const timeSinceLastRefill = (now - state.tokenBucket.lastRefill) / 1000;
    
    // Refill tokens
    const tokensToAdd = timeSinceLastRefill * state.tokenBucket.refillRate;
    state.tokenBucket.tokens = Math.min(
      state.tokenBucket.capacity,
      state.tokenBucket.tokens + tokensToAdd
    );
    state.tokenBucket.lastRefill = now;

    // Check if we have tokens
    if (state.tokenBucket.tokens < 1) {
      return false;
    }

    // Consume token
    state.tokenBucket.tokens -= 1;
    return true;
  }

  public checkIataChange(state: ClientTrustState, iata: string): boolean {
    const now = Date.now();
    const twentyFourHoursAgo = now - 86400000;

    // Clean old history
    state.iataHistory = state.iataHistory.filter(
      item => item.lastSeen > twentyFourHoursAgo
    );

    // Check if this is a new IATA
    if (state.currentIata && state.currentIata !== iata) {
      const existingEntry = state.iataHistory.find(item => item.iata === iata);
      
      if (!existingEntry) {
        // New IATA
        state.iataChangeCount24h = state.iataHistory.length + 1;
        
        console.log(`[ABUSE] [${state.publicKey.substring(0, 8)}] IATA change detected (${state.currentIata} -> ${iata}, total: ${state.iataChangeCount24h}/${this.config.maxIataChanges24h} in 24h)`);
        
        if (state.iataChangeCount24h > this.config.maxIataChanges24h) {
          this.muteClient(state, `iata_changes_exceeded (${state.iataChangeCount24h} changes in 24h)`);
          return false;
        }
        
        state.iataHistory.push({
          iata,
          firstSeen: now,
          lastSeen: now,
        });
      } else {
        existingEntry.lastSeen = now;
      }
      
      state.currentIata = iata;
    } else if (!state.currentIata) {
      // First IATA
      state.currentIata = iata;
      state.iataHistory.push({
        iata,
        firstSeen: now,
        lastSeen: now,
      });
    } else {
      // Same IATA, update last seen
      const entry = state.iataHistory.find(item => item.iata === iata);
      if (entry) {
        entry.lastSeen = now;
      }
    }

    return true;
  }

  public checkAnomalies(state: ClientTrustState, packet: any): boolean {
    // Additional anomaly checks can be added here
    return true;
  }

  private recordAnomaly(state: ClientTrustState, type: string, details: string): void {
    state.anomalyCount++;
    state.anomalies.push({
      type,
      details,
      timestamp: Date.now(),
    });

    // Keep only the most recent entries - anomalyCount carries the total for
    // threshold checks, so the log is purely diagnostic
    if (state.anomalies.length > MAX_STORED_ANOMALIES) {
      state.anomalies.shift();
    }

    debug(() => `[ABUSE] [${state.publicKey.substring(0, 8)}] Anomaly: ${type} - ${details}`);

    if (state.anomalyCount >= this.config.anomalyThreshold) {
      this.muteClient(state, `anomaly_threshold_exceeded (${state.anomalyCount} anomalies)`);
    }
  }

  public muteClient(state: ClientTrustState, reason: string): void {
    if (state.status === 'muted') {
      return;
    }

    // Only actually mute if enforcement is enabled
    if (this.config.enforcementEnabled) {
      state.status = 'muted';
      state.mutedAt = Date.now();
      state.muteReason = reason;
      this.stats.totalClientsMuted++;
      console.log(`[ABUSE] [${state.publicKey.substring(0, 8)}] MUTED (reason: ${reason})`);
    } else if (Date.now() - (state.wouldMuteLoggedAt ?? 0) > WOULD_MUTE_LOG_INTERVAL_MS) {
      state.wouldMuteLoggedAt = Date.now();
      console.log(`[ABUSE] [${state.publicKey.substring(0, 8)}] WOULD MUTE (reason: ${reason}) [enforcement disabled]`);
    }
  }
}

