import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { acceptsPassword, hashPassword, loadEnvSubscribers, mayReceive, parseSubscriberList } from '../src/subscribers.js';

const app = { username: 'app', passwords: [hashPassword('pw')], role: 2, allow: ['#'] };
const parse = (subscribers: unknown, version: unknown = '1') => parseSubscriberList(JSON.stringify({ version, subscribers }), 2);

describe('parseSubscriberList', () => {
  it('reads subscribers, with no access unless it is allowed', () => {
    const { version, subscribers } = parse([app, { username: 'bare', role: 3, maxConnections: 5 }], '2026-12-22T01:02:03Z');
    assert.equal(version, '2026-12-22T01:02:03Z');
    assert.equal(subscribers.get('app')!.maxConnections, 2);
    assert.equal(acceptsPassword(subscribers.get('app')!, 'pw'), true);
    assert.equal(acceptsPassword(subscribers.get('app')!, 'PW'), false);
    assert.equal(mayReceive(subscribers.get('app')!, ['meshcore', 'SEA']), true);

    const bare = subscribers.get('bare')!;
    assert.equal(bare.maxConnections, 5);
    assert.equal(acceptsPassword(bare, ''), false);
    assert.equal(mayReceive(bare, ['meshcore', 'SEA']), false);
  });

  it('refuses the whole list if any part is wrong', () => {
    const cases: [unknown, RegExp][] = [
      ['nope', /must be a list/],
      [[app, { ...app, username: 'boss', role: 1 }], /subscriber 2: role must be 2 or 3/],
      [[{ ...app, role: '2' }], /role must be 2 or 3/],
      [[app, app], /subscriber 2: username is listed twice/],
      [[{ ...app, username: 'v1_x' }], /invalid username/],
      [[{ ...app, username: 'a/b' }], /invalid username/],
      [[null], /subscriber 1: invalid username/],
      [[{ ...app, allow: ['meshcore/#/status'] }], /invalid topic/],
      [[{ ...app, deny: ['meshcore/{SEA'] }], /invalid topic/],
      [[{ ...app, allow: '#' }], /allow must be a list of strings/],
      [[{ ...app, deny: [1] }], /deny must be a list of strings/],
      [[{ ...app, passwords: ['plaintext'] }], /invalid password hash/],
      [[{ ...app, maxConnections: 0 }], /invalid maxConnections/],
      [[{ ...app, maxConnections: 1.5 }], /invalid maxConnections/],
    ];
    for (const [subscribers, reason] of cases) assert.throws(() => parse(subscribers), reason);
    for (const version of [undefined, 1, '', 'a b', 'x'.repeat(65)]) assert.throws(() => parse([app], version ?? null), /invalid version/);
    assert.throws(() => parseSubscriberList('null', 2), /invalid version/);
  });

  it('does not quote a list that is not JSON', () => {
    assert.throws(() => parseSubscriberList('hash {', 2), { message: 'not valid JSON' });
  });
});

describe('loadEnvSubscribers', () => {
  it('reads roles, limits and regions, and stops at the first gap', () => {
    const subscribers = loadEnvSubscribers({
      SUBSCRIBER_1: 'admin:a:1:10',
      SUBSCRIBER_2: 'plain:b',
      SUBSCRIBER_3: 'broken',
      SUBSCRIBER_4: 'regional:c:2:D:SEA,PDX',
      SUBSCRIBER_5: 'mistake:d:9:-1:seattle',
      SUBSCRIBER_7: 'unreached:e:2',
    }, 2);
    assert.deepEqual([...subscribers].map(([name, s]) => [name, s.role, s.maxConnections]),
      [['admin', 1, 10], ['plain', 3, 2], ['regional', 2, 2], ['mistake', 3, 2]]);
    const gets = (name: string, topic: string) => mayReceive(subscribers.get(name)!, topic.split('/'));
    assert.equal(gets('plain', 'meshcore/LAX/KEY/raw'), true);
    assert.equal(gets('regional', 'meshcore/SEA/KEY/raw'), true);
    assert.equal(gets('regional', 'meshcore/LAX/KEY/raw'), false);
    assert.equal(gets('mistake', 'meshcore/SEA/KEY/raw'), false);
    assert.equal(acceptsPassword(subscribers.get('plain')!, 'b'), true);
  });
});
