/**
 * Publish and login limits counted per client address rather than per public key.
 */

/** A token bucket per key: a steady rate, and a burst for a backlog */
export class TokenBuckets {
  private buckets = new Map<string, { tokens: number; updatedAt: number }>();

  /** @param ratePerSecond 0 turns the limit off */
  constructor(readonly ratePerSecond: number, readonly burst: number) {}

  get enabled(): boolean {
    return this.ratePerSecond > 0;
  }

  /** Spend one token for this key. Returns false, and spends nothing, if there is none left. */
  spend(key: string, now = Date.now()): boolean {
    if (!this.enabled) return true;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { tokens: this.burst, updatedAt: now };
      this.buckets.set(key, bucket);
    }
    const earned = Math.max(0, now - bucket.updatedAt) / 1000 * this.ratePerSecond;
    bucket.tokens = Math.min(this.burst, bucket.tokens + earned);
    bucket.updatedAt = now;
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }

  /** Forget buckets that have filled up again: a full bucket is the same as none */
  prune(now = Date.now()): void {
    const refillMs = this.burst / this.ratePerSecond * 1000;
    for (const [key, { updatedAt }] of this.buckets) {
      if (now - updatedAt > refillMs) this.buckets.delete(key);
    }
  }

  get size(): number {
    return this.buckets.size;
  }
}

/** How many public keys the broker has not seen before one address may log in with per window */
export class NewKeyLimiter {
  // Per address: the new keys it logged in with, and when each was first seen
  private keysByAddress = new Map<string, Map<string, number>>();

  /** @param maxPerWindow 0 turns the limit off */
  constructor(readonly maxPerWindow: number, readonly windowMs = 3600000) {}

  /**
   * Read-only check: whether allow() would accept this key right now, without consuming a slot.
   * Lets callers reject over-limit addresses before doing expensive verification.
   */
  canAllow(address: string, publicKey: string, now = Date.now()): boolean {
    if (this.maxPerWindow <= 0) return true;
    const keys = this.keysByAddress.get(address);
    if (!keys) return true;
    let active = 0;
    for (const [key, firstSeen] of keys) {
      if (now - firstSeen >= this.windowMs) continue;
      if (key === publicKey) return true;
      active++;
    }
    return active < this.maxPerWindow;
  }

  /**
   * Whether this address may log in with this new key. A key it already used in the
   * window is allowed again (reconnects do not count twice).
   */
  allow(address: string, publicKey: string, now = Date.now()): boolean {
    if (this.maxPerWindow <= 0) return true;
    let keys = this.keysByAddress.get(address);
    if (keys) {
      for (const [key, firstSeen] of keys) {
        if (now - firstSeen >= this.windowMs) keys.delete(key);
      }
    } else {
      keys = new Map();
      this.keysByAddress.set(address, keys);
    }
    if (keys.has(publicKey)) return true;
    if (keys.size >= this.maxPerWindow) return false;
    keys.set(publicKey, now);
    return true;
  }

  /** New keys this address used in the window */
  count(address: string, now = Date.now()): number {
    let count = 0;
    for (const firstSeen of this.keysByAddress.get(address)?.values() ?? []) {
      if (now - firstSeen < this.windowMs) count++;
    }
    return count;
  }

  /** Forget keys older than the window, and addresses with none left */
  prune(now = Date.now()): void {
    for (const [address, keys] of this.keysByAddress) {
      for (const [key, firstSeen] of keys) {
        if (now - firstSeen >= this.windowMs) keys.delete(key);
      }
      if (keys.size === 0) this.keysByAddress.delete(address);
    }
  }

  get size(): number {
    return this.keysByAddress.size;
  }
}

/** Concurrent connections open per key (e.g., per public key) */
export class KeyConnections<T extends { client?: { id?: string } }> {
  private active = new Map<string, Set<T>>();
  private lastEvictionLog = new Map<string, number>();

  constructor(readonly maxPerKey: number) {}

  /** Connections open for this key, optionally excluding one that a same-clientId reconnect replaces */
  count(key: string, excludeClientId?: string): number {
    const conns = this.active.get(key);
    if (!conns) return 0;
    if (excludeClientId === undefined) return conns.size;
    let others = 0;
    for (const conn of conns) {
      if (conn.client?.id !== excludeClientId) others++;
    }
    return others;
  }

  /** Whether adding a connection with clientId stays within the per-key limit */
  canAdd(key: string, clientId: string, max = this.maxPerKey): boolean {
    return this.count(key, clientId) < max;
  }

  /**
   * Remove and return the oldest connection(s) for this key so adding a connection with
   * clientId stays within max. Connections with the same clientId are not counted or evicted.
   */
  evictExcess(key: string, clientId: string, max = this.maxPerKey): T[] {
    const conns = this.active.get(key);
    if (!conns) return [];
    const others: T[] = [];
    for (const conn of conns) {
      if (conn.client?.id !== clientId) others.push(conn);
    }
    const excess = others.length - (max - 1);
    if (excess <= 0) return [];
    const evicted = others.slice(0, excess);
    for (const conn of evicted) conns.delete(conn);
    if (conns.size === 0) this.active.delete(key);
    return evicted;
  }

  add(key: string, conn: T): void {
    let conns = this.active.get(key);
    if (!conns) {
      conns = new Set();
      this.active.set(key, conns);
    }
    conns.add(conn);
  }

  delete(key: string, conn: T): void {
    const conns = this.active.get(key);
    if (!conns) return;
    conns.delete(conn);
    if (conns.size === 0) this.active.delete(key);
  }

  /** Returns true at most once per key per intervalMs (default 10 minutes) */
  shouldLogEviction(key: string, now = Date.now(), intervalMs = 10 * 60_000): boolean {
    const last = this.lastEvictionLog.get(key);
    if (last !== undefined && now - last < intervalMs) return false;
    this.lastEvictionLog.set(key, now);
    return true;
  }

  /** Forget eviction log timestamps older than intervalMs */
  pruneEvictionLogs(now = Date.now(), intervalMs = 10 * 60_000): void {
    for (const [key, at] of this.lastEvictionLog) {
      if (now - at >= intervalMs) this.lastEvictionLog.delete(key);
    }
  }

  get keyCount(): number {
    return this.active.size;
  }
}
