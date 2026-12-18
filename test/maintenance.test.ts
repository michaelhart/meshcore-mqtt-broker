import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadMqttConfig } from '../src/config.js';
import { disconnectExpiredPublishers, purgeBlockedRetained } from '../src/maintenance.js';
import type { ManagedStream } from '../src/maintenance.js';
import { MemoryStore } from '../src/memory-store.js';

function fakeStream(session: ManagedStream['client'] extends { session?: infer S } ? S : never): ManagedStream & { destroyed: boolean } {
  const s = {
    client: session ? { session } : undefined,
    closeReason: '',
    closeDelayMs: 30_000,
    destroyed: false,
    destroy() { s.destroyed = true; },
  };
  return s;
}

describe('disconnectExpiredPublishers', () => {
  const NOW = 1_800_000_000;

  it('does nothing when disabled (DISCONNECT_EXPIRED_SESSIONS=false)', () => {
    const expired = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW - 3600 } });
    const closed = disconnectExpiredPublishers([expired], NOW, false);
    assert.equal(closed, 0);
    assert.equal(expired.destroyed, false);
  });

  it('disconnects publisher sessions whose token exp has passed when enabled, leaving active publishers and subscribers alone', () => {
    const expired = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW - 1 } });
    const exactNow = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW } });
    const active = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW + 60 } });
    const subscriber = fakeStream({ type: 'subscriber' });
    const unauth = fakeStream(undefined);

    const closed = disconnectExpiredPublishers([expired, exactNow, active, subscriber, unauth], NOW, true);
    assert.equal(closed, 1);
    assert.equal(expired.destroyed, true);
    assert.equal(expired.closeReason, 'token expired');
    assert.equal(expired.closeDelayMs, 0);
    assert.equal(exactNow.destroyed, false);
    assert.equal(active.destroyed, false);
    assert.equal(subscriber.destroyed, false);
    assert.equal(unauth.destroyed, false);
  });

  it('defaults DISCONNECT_EXPIRED_SESSIONS to false and enables only when set to "true"', () => {
    const saved = {
      MQTT_WS_PORT: process.env.MQTT_WS_PORT,
      MQTT_HOST: process.env.MQTT_HOST,
      AUTH_EXPECTED_AUDIENCE: process.env.AUTH_EXPECTED_AUDIENCE,
      DISCONNECT_EXPIRED_SESSIONS: process.env.DISCONNECT_EXPIRED_SESSIONS,
    };
    try {
      process.env.MQTT_WS_PORT = '8883';
      process.env.MQTT_HOST = '127.0.0.1';
      process.env.AUTH_EXPECTED_AUDIENCE = 'test.broker';
      delete process.env.DISCONNECT_EXPIRED_SESSIONS;
      assert.equal(loadMqttConfig().disconnectExpiredSessions, false);

      process.env.DISCONNECT_EXPIRED_SESSIONS = 'false';
      assert.equal(loadMqttConfig().disconnectExpiredSessions, false);

      process.env.DISCONNECT_EXPIRED_SESSIONS = 'true';
      assert.equal(loadMqttConfig().disconnectExpiredSessions, true);
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });
});

describe('purgeBlockedRetained', () => {
  it('deletes retained /internal topics for blocked keys and keeps unblocked keys', () => {
    const store = new MemoryStore();
    const keyBlocked = 'AA'.repeat(32);
    const keyAllowed = 'BB'.repeat(32);
    const blockedTopic = `meshcore/SEA/${keyBlocked}/internal`;
    const allowedTopic = `meshcore/SEA/${keyAllowed}/internal`;

    store.storeRetained({ topic: blockedTopic, payload: Buffer.from('{"a":1}'), retain: true });
    store.storeRetained({ topic: allowedTopic, payload: Buffer.from('{"b":2}'), retain: true });
    assert.equal(store.retainedCount, 2);

    const internalTopics = new Map<string, string>([
      [keyBlocked, blockedTopic],
      [keyAllowed, allowedTopic],
    ]);

    const removed = purgeBlockedRetained(
      internalTopics,
      key => key === keyBlocked,
      topic => store.deleteRetained(topic),
    );

    assert.equal(removed, 1);
    assert.equal(internalTopics.has(keyBlocked), false);
    assert.equal(internalTopics.get(keyAllowed), allowedTopic);
    assert.equal(store.retainedCount, 1);
  });
});
