import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { AbuseDetector } from '../src/abuse-detector.js';
import type { AbuseConfig } from '../src/abuse-detector.js';

const KEY = 'CD'.repeat(32);
const dir = mkdtempSync(join(tmpdir(), 'abuse-detector-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

let dbNum = 0;
function makeConfig(overrides: Partial<AbuseConfig> = {}): AbuseConfig {
  return {
    duplicateWindowSize: 100,
    duplicateWindowMs: 300_000,
    duplicateThreshold: 10,
    maxDuplicatesPerPacket: 2,
    duplicateRateThreshold: 0.3,
    duplicateRateWindowMs: 300_000,
    bucketCapacity: 3,
    bucketRefillRate: 0.001,
    maxPacketSize: 255,
    maxTopicsPerDay: 3,
    anomalyThreshold: 10,
    maxIataChanges24h: 2,
    topicHistorySize: 50,
    topicHistoryWindowMs: 86_400_000,
    persistencePath: join(dir, `abuse-${++dbNum}.db`),
    persistenceIntervalMs: 300_000,
    stateRetentionMs: 604_800_000,
    enforcementEnabled: false,
    ...overrides,
  };
}

describe('AbuseDetector enforcement gating', () => {
  it('never silences when enforcementEnabled is false (even after hitting limits or persisted muted state)', () => {
    const dbPath = join(dir, `shared-${++dbNum}.db`);

    // First run with enforcement enabled to mute the client and persist it
    const enforced = new AbuseDetector(makeConfig({ persistencePath: dbPath, enforcementEnabled: true }));
    const state1 = enforced.initializeClient(KEY, `v1_${KEY}`, '203.0.113.10');
    const msg = { origin_id: KEY, raw: '0102' };
    const buf = (i: number) => Buffer.from(JSON.stringify({ ...msg, seq: i }));
    assert.equal(enforced.recordPacket(state1, buf(1), msg), true);
    assert.equal(enforced.recordPacket(state1, buf(2), msg), true);
    assert.equal(enforced.recordPacket(state1, buf(3), msg), true);
    // 4th packet drains bucketCapacity=3 -> mutes client
    assert.equal(enforced.recordPacket(state1, buf(4), msg), false);
    assert.equal(state1.status, 'muted');
    assert.equal(enforced.shouldSilencePacket({ publicKey: KEY }), true);
    assert.equal(state1.totalPacketsSilenced, 1);
    enforced.shutdown();

    // Reload the same DB with enforcementEnabled: false
    const disabled = new AbuseDetector(makeConfig({ persistencePath: dbPath, enforcementEnabled: false }));
    try {
      const state2 = disabled.getClientStats(KEY)!;
      assert.equal(state2.status, 'muted');
      assert.equal(disabled.shouldSilencePacket({ publicKey: KEY }), false);
      assert.equal(disabled.shouldSilencePacket({ publicKey: KEY }, true), false);
      assert.equal(state2.totalPacketsSilenced, 1); // Unchanged
    } finally {
      disabled.shutdown();
    }
  });

  it('silences individual rejected packets (e.g. excess duplicates) and muted clients when enforcementEnabled is true', () => {
    const detector = new AbuseDetector(makeConfig({
      enforcementEnabled: true,
      bucketCapacity: 20,
      maxDuplicatesPerPacket: 2,
    }));
    try {
      const state = detector.initializeClient(KEY, `v1_${KEY}`, '203.0.113.11');
      const dupPayload = Buffer.from(JSON.stringify({ origin_id: KEY, raw: 'aabb' }));
      const msg = { origin_id: KEY, raw: 'aabb' };

      // 1st and 2nd copies allowed
      assert.equal(detector.recordPacket(state, dupPayload, msg), true);
      assert.equal(detector.shouldSilencePacket({ publicKey: KEY }, false), false);
      assert.equal(detector.recordPacket(state, dupPayload, msg), true);
      assert.equal(detector.shouldSilencePacket({ publicKey: KEY }, false), false);

      // 3rd copy exceeds maxDuplicatesPerPacket=2 -> recordPacket returns false
      const allowed = detector.recordPacket(state, dupPayload, msg);
      assert.equal(allowed, false);
      assert.equal(state.status, 'allowed'); // Not yet at anomalyThreshold=10
      assert.equal(detector.shouldSilencePacket({ publicKey: KEY }, !allowed), true);
      assert.equal(state.totalPacketsSilenced, 1);

      // Exceeding IATA changes mutes the client -> subsequent packets silenced too
      assert.equal(detector.checkIataChange(state, 'SEA'), true);
      assert.equal(detector.checkIataChange(state, 'PDX'), true);
      assert.equal(detector.checkIataChange(state, 'BOS'), false);
      assert.equal(state.status, 'muted');
      assert.equal(detector.shouldSilencePacket({ publicKey: KEY }), true);
      assert.equal(state.totalPacketsSilenced, 2);
    } finally {
      detector.shutdown();
    }
  });
});
