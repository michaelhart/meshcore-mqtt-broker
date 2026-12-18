import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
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

  it('disconnects publisher sessions whose token exp has passed, leaving active publishers and subscribers alone', () => {
    const expired = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW - 1 } });
    const exactNow = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW } });
    const active = fakeStream({ type: 'publisher', tokenPayload: { exp: NOW + 60 } });
    const subscriber = fakeStream({ type: 'subscriber' });
    const unauth = fakeStream(undefined);

    const closed = disconnectExpiredPublishers([expired, exactNow, active, subscriber, unauth], NOW);
    assert.equal(closed, 1);
    assert.equal(expired.destroyed, true);
    assert.equal(expired.closeReason, 'token expired');
    assert.equal(expired.closeDelayMs, 0);
    assert.equal(exactNow.destroyed, false);
    assert.equal(active.destroyed, false);
    assert.equal(subscriber.destroyed, false);
    assert.equal(unauth.destroyed, false);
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
