/**
 * Rate limiting for failed connection attempts by IP address
 */

import { isIPv6 } from 'node:net';

/** IPv6 customers get at least a /64, so count the whole /64 as one address */
export function rateLimitKey(ip: string): string {
  if (!isIPv6(ip) || ip.startsWith('::ffff:')) return ip;
  const [head, tail] = ip.split('::');
  const groups = head ? head.split(':') : [];
  if (tail !== undefined) {
    const tailGroups = tail ? tail.split(':') : [];
    while (groups.length + tailGroups.length < 8) groups.push('0');
    groups.push(...tailGroups);
  }
  return groups.slice(0, 4).map(group => parseInt(group, 16).toString(16)).join(':') + '::/64';
}

interface RateLimitRecord {
  count: number;
  firstFailure: number;
  blockedUntil?: number;
}

export class RateLimiter {
  private failedConnectionsByIP = new Map<string, RateLimitRecord>();
  private readonly windowMs: number;
  private readonly maxFailedConnections: number;
  private readonly blockDurationMs: number;

  constructor(
    windowMs: number = 60000,        // 1 minute
    maxFailedConnections: number = 10,
    blockDurationMs: number = 300000  // 5 minutes
  ) {
    this.windowMs = windowMs;
    this.maxFailedConnections = maxFailedConnections;
    this.blockDurationMs = blockDurationMs;
  }

  /**
   * Check if an IP address is currently blocked
   */
  isBlocked(ip: string): boolean {
    const key = rateLimitKey(ip);
    const record = this.failedConnectionsByIP.get(key);
    if (!record) return false;

    if (record.blockedUntil && Date.now() < record.blockedUntil) {
      return true;
    }

    // Reset if window expired
    if (Date.now() - record.firstFailure > this.windowMs) {
      this.failedConnectionsByIP.delete(key);
      return false;
    }

    return false;
  }

  /** Forget addresses whose window and block have both passed */
  prune(): void {
    const now = Date.now();
    for (const [key, record] of this.failedConnectionsByIP) {
      if (now - record.firstFailure > this.windowMs && now >= (record.blockedUntil ?? 0)) {
        this.failedConnectionsByIP.delete(key);
      }
    }
  }

  /**
   * Record a failed connection attempt from an IP
   * Returns true if the IP should now be blocked
   */
  recordFailure(ip: string): boolean {
    const now = Date.now();
    const key = rateLimitKey(ip);
    const record = this.failedConnectionsByIP.get(key);

    if (!record) {
      this.failedConnectionsByIP.set(key, { count: 1, firstFailure: now });
      return false;
    }

    // Already blocked: connections from before the block may still be failing
    if (record.blockedUntil && now < record.blockedUntil) {
      return false;
    }

    // Reset if window expired
    if (now - record.firstFailure > this.windowMs) {
      this.failedConnectionsByIP.set(key, { count: 1, firstFailure: now });
      return false;
    }

    record.count++;

    // Block if threshold exceeded
    if (record.count >= this.maxFailedConnections && !record.blockedUntil) {
      record.blockedUntil = now + this.blockDurationMs;
      console.log(
        `[RATE_LIMIT] Blocking IP ${ip} for ${this.blockDurationMs / 1000}s ` +
        `(${record.count} failed connections in ${this.windowMs / 1000}s)`
      );
      return true;
    }

    return false;
  }
}

