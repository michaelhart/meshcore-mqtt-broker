import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { KeyConnections, NewKeyLimiter, TokenBuckets } from '../src/publish-limits.js';
import { rateLimitKey } from '../src/rate-limiter.js';

const key = (n: number) => n.toString(16).toUpperCase().padStart(64, '0');

describe('TokenBuckets (per-address publish limit)', () => {
  it('allows the burst, then the steady rate', () => {
    const limit = new TokenBuckets(50, 5000);
    const t0 = 1_000_000;
    for (let i = 0; i < 5000; i++) assert.equal(limit.spend('203.0.113.7', t0), true, `message ${i}`);
    assert.equal(limit.spend('203.0.113.7', t0), false);
    // One second later: 50 more
    let allowed = 0;
    for (let i = 0; i < 100; i++) if (limit.spend('203.0.113.7', t0 + 1000)) allowed++;
    assert.equal(allowed, 50);
  });

  it('holds 100 connections from one address, each with its own key, to the address total', () => {
    // Each connection has a different key, so only the address limit applies
    const perKey = new TokenBuckets(50, 1000);
    const perAddress = new TokenBuckets(50, 5000);
    const t0 = 2_000_000;
    let accepted = 0;
    for (let second = 0; second < 60; second++) {
      for (let connection = 0; connection < 100; connection++) {
        for (let message = 0; message < 50; message++) {
          const now = t0 + second * 1000;
          if (perAddress.spend('198.51.100.1', now) && perKey.spend(key(connection), now)) accepted++;
        }
      }
    }
    // 5000/s offered for a minute: the burst plus 50/s gets through, not 300,000
    assert.ok(accepted <= 5000 + 60 * 50, `accepted ${accepted}`);
    assert.ok(accepted >= 5000 + 59 * 50, `accepted ${accepted}`);
  });

  it('lets 20 real observers behind one NAT through', () => {
    // Busiest real observer averages under 2 messages/s. Give each 2/s for 10 minutes,
    // after a backlog of 200 at once when they all reconnect (broker restart)
    const perAddress = new TokenBuckets(50, 5000);
    const t0 = 3_000_000;
    for (let second = 0; second < 600; second++) {
      const burst = second === 0 ? 200 : 2;
      for (let observer = 0; observer < 20; observer++) {
        for (let message = 0; message < burst; message++) {
          assert.equal(perAddress.spend('192.0.2.1', t0 + second * 1000), true, `second ${second}`);
        }
      }
    }
  });

  it('counts an IPv6 /64 as one address, other /64s separately', () => {
    const perAddress = new TokenBuckets(1, 2);
    const now = 4_000_000;
    assert.equal(perAddress.spend(rateLimitKey('2001:db8:1:2::a'), now), true);
    assert.equal(perAddress.spend(rateLimitKey('2001:db8:1:2:ffff::b'), now), true);
    assert.equal(perAddress.spend(rateLimitKey('2001:db8:1:2:1234:5678:9abc:def0'), now), false);
    assert.equal(perAddress.spend(rateLimitKey('2001:db8:1:3::a'), now), true);
  });

  it('keeps addresses apart', () => {
    const perAddress = new TokenBuckets(1, 1);
    assert.equal(perAddress.spend('203.0.113.1', 0), true);
    assert.equal(perAddress.spend('203.0.113.1', 0), false);
    assert.equal(perAddress.spend('203.0.113.2', 0), true);
  });

  it('is off at rate 0', () => {
    const off = new TokenBuckets(0, 1);
    for (let i = 0; i < 10_000; i++) assert.equal(off.spend('203.0.113.1', 0), true);
    assert.equal(off.size, 0);
  });

  it('forgets buckets once they are full again', () => {
    const limit = new TokenBuckets(50, 5000);
    limit.spend('203.0.113.1', 0);
    limit.prune(50_000);
    assert.equal(limit.size, 1);
    limit.prune(100_001);
    assert.equal(limit.size, 0);
  });
});

describe('NewKeyLimiter (new public keys per address per hour)', () => {
  const HOUR = 3600_000;

  it('allows the limit, then refuses more new keys from that address', () => {
    const limiter = new NewKeyLimiter(20);
    for (let i = 0; i < 20; i++) assert.equal(limiter.allow('203.0.113.7', key(i), 0), true);
    assert.equal(limiter.allow('203.0.113.7', key(20), 1000), false);
    assert.equal(limiter.count('203.0.113.7', 1000), 20);
    // Other addresses are not affected
    assert.equal(limiter.allow('203.0.113.8', key(20), 1000), true);
  });

  it('lets a key it already counted reconnect', () => {
    const limiter = new NewKeyLimiter(2);
    assert.equal(limiter.allow('203.0.113.7', key(1), 0), true);
    assert.equal(limiter.allow('203.0.113.7', key(2), 0), true);
    for (let i = 0; i < 50; i++) {
      assert.equal(limiter.allow('203.0.113.7', key(1), i * 1000), true);
      assert.equal(limiter.allow('203.0.113.7', key(2), i * 1000), true);
    }
    assert.equal(limiter.allow('203.0.113.7', key(3), 60_000), false);
  });

  it('makes room again an hour after each key was first seen', () => {
    const limiter = new NewKeyLimiter(2);
    assert.equal(limiter.allow('203.0.113.7', key(1), 0), true);
    assert.equal(limiter.allow('203.0.113.7', key(2), HOUR / 2), true);
    assert.equal(limiter.allow('203.0.113.7', key(3), HOUR - 1), false);
    assert.equal(limiter.allow('203.0.113.7', key(3), HOUR), true);
    assert.equal(limiter.allow('203.0.113.7', key(4), HOUR), false);
    assert.equal(limiter.allow('203.0.113.7', key(4), HOUR + HOUR / 2), true);
  });

  it('allows 20 new keys per address per hour across 3 addresses', () => {
    const limiter = new NewKeyLimiter(20);
    let accepted = 0;
    for (let i = 0; i < 190; i++) {
      if (limiter.allow(`198.51.100.${i % 3}`, key(i), i * 1000)) accepted++;
    }
    assert.equal(accepted, 60);
  });

  it('counts an IPv6 /64 as one address', () => {
    const limiter = new NewKeyLimiter(1);
    assert.equal(limiter.allow(rateLimitKey('2001:db8:1:2::1'), key(1), 0), true);
    assert.equal(limiter.allow(rateLimitKey('2001:db8:1:2::2'), key(2), 0), false);
    assert.equal(limiter.allow(rateLimitKey('2001:db8:1:3::1'), key(2), 0), true);
  });

  it('is off at 0', () => {
    const limiter = new NewKeyLimiter(0);
    for (let i = 0; i < 1000; i++) assert.equal(limiter.allow('203.0.113.7', key(i), 0), true);
    assert.equal(limiter.size, 0);
  });

  it('forgets addresses whose keys are all older than the window', () => {
    const limiter = new NewKeyLimiter(5);
    limiter.allow('203.0.113.7', key(1), 0);
    limiter.allow('203.0.113.8', key(2), HOUR / 2);
    limiter.prune(HOUR);
    assert.equal(limiter.size, 1);
    limiter.prune(HOUR + HOUR / 2);
    assert.equal(limiter.size, 0);
  });

  it('canAllow checks the limit without consuming a slot', () => {
    const limiter = new NewKeyLimiter(2);
    assert.equal(limiter.canAllow('203.0.113.7', key(1), 0), true);
    assert.equal(limiter.canAllow('203.0.113.7', key(2), 0), true);
    assert.equal(limiter.canAllow('203.0.113.7', key(3), 0), true);
    assert.equal(limiter.count('203.0.113.7', 0), 0);
    assert.equal(limiter.size, 0);

    assert.equal(limiter.allow('203.0.113.7', key(1), 0), true);
    assert.equal(limiter.allow('203.0.113.7', key(2), 0), true);
    assert.equal(limiter.canAllow('203.0.113.7', key(3), 1000), false);
    // Already-counted key may still reconnect
    assert.equal(limiter.canAllow('203.0.113.7', key(1), 1000), true);
    // Once window expires, canAllow opens up again
    assert.equal(limiter.canAllow('203.0.113.7', key(3), HOUR), true);
  });
});

describe('KeyConnections (concurrent connections per public key)', () => {
  it('evicts the oldest connection(s) when over the limit, allows same-clientId replacement, and rate-limits eviction logs', () => {
    const conns = new KeyConnections<{ client: { id: string } }>(3);
    const k = key(1);
    const c1 = { client: { id: `${k}/a` } };
    const c2 = { client: { id: `${k}/b` } };
    const c3 = { client: { id: `${k}/c` } };
    const c4 = { client: { id: `${k}/d` } };
    const c5 = { client: { id: `${k}/e` } };

    assert.equal(conns.canAdd(k, `${k}/a`), true);
    conns.add(k, c1);
    conns.add(k, c2);
    conns.add(k, c3);

    // Reconnecting with an existing clientId replaces it directly without evicting others
    assert.deepEqual(conns.evictExcess(k, `${k}/a`), []);
    assert.equal(conns.count(k), 3);

    // 4th distinct clientId evicts the oldest connection (c1)
    assert.deepEqual(conns.evictExcess(k, `${k}/d`), [c1]);
    conns.add(k, c4);
    assert.equal(conns.count(k), 3);

    // 5th distinct clientId evicts the next oldest (c2)
    assert.deepEqual(conns.evictExcess(k, `${k}/e`), [c2]);
    conns.add(k, c5);
    assert.equal(conns.count(k), 3);

    // Another key is unaffected
    assert.deepEqual(conns.evictExcess(key(2), `${key(2)}/a`), []);

    // Eviction logging is rate-limited to once per key per 10 minutes
    const t0 = 1_000_000;
    const TEN_MIN = 10 * 60_000;
    assert.equal(conns.shouldLogEviction(k, t0), true);
    assert.equal(conns.shouldLogEviction(k, t0 + 1000), false);
    assert.equal(conns.shouldLogEviction(k, t0 + TEN_MIN - 1), false);
    assert.equal(conns.shouldLogEviction(key(2), t0 + 1000), true);
    assert.equal(conns.shouldLogEviction(k, t0 + TEN_MIN), true);
    conns.pruneEvictionLogs(t0 + 2 * TEN_MIN);
    assert.equal(conns.shouldLogEviction(k, t0 + 2 * TEN_MIN), true);

    conns.delete(k, c3);
    conns.delete(k, c4);
    conns.delete(k, c5);
    assert.equal(conns.keyCount, 0);
  });
});
