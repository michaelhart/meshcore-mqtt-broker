import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  MAX_PUBLISHER_SUBSCRIPTIONS,
  MAX_SUBSCRIPTIONS,
  MAX_TOPIC_LENGTH,
  checkPublishTopic,
  checkSubscribeTopic,
  parseRegions,
  parseTopicRule,
  topicMatches,
  topicsOverlap,
} from '../src/topics.js';

const KEY = '7E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C9400';
const OTHER_KEY = 'AB'.repeat(32);

describe('checkPublishTopic', () => {
  it('accepts packets, status, raw, and serial/responses with valid IATA or test', () => {
    assert.deepEqual(
      checkPublishTopic(`meshcore/SEA/${KEY}/packets`, KEY),
      { topic: `meshcore/SEA/${KEY}/packets`, location: 'SEA', subtopic: 'packets' },
    );
    assert.deepEqual(
      checkPublishTopic(`meshcore/PDX/${KEY.toLowerCase()}/status`, KEY),
      { topic: `meshcore/PDX/${KEY}/status`, location: 'PDX', subtopic: 'status' },
    );
    assert.deepEqual(
      checkPublishTopic(`meshcore/SEA/${KEY}/raw`, KEY),
      { topic: `meshcore/SEA/${KEY}/raw`, location: 'SEA', subtopic: 'raw' },
    );
    assert.deepEqual(
      checkPublishTopic(`meshcore/TEST/${KEY}/serial/responses`, KEY),
      { topic: `meshcore/test/${KEY}/serial/responses`, location: 'test', subtopic: 'serial/responses' },
    );
  });

  it('rejects any subtopic outside packets, status, raw, and serial/responses', () => {
    for (const subtopic of [
      'internal',
      'x/internal',
      'INTERNAL',
      'serial/commands',
      'x/serial/commands',
      'serial',
      'packets/extra',
      'status/extra',
      'raw/extra',
      'other',
      '',
    ]) {
      const res = checkPublishTopic(`meshcore/SEA/${KEY}/${subtopic}`, KEY);
      assert.equal(typeof res, 'string', `expected ${subtopic} to be rejected`);
    }
  });

  it('rejects invalid locations, keys, wildcards, control chars, and overly long topics', () => {
    assert.equal(typeof checkPublishTopic(`meshcore/XXX/${KEY}/packets`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/sea/${KEY}/packets`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/QQQ/${KEY}/packets`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/SEA/${OTHER_KEY}/packets`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/SEA/${KEY}/packets\x00`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/SEA/${KEY}/packets\n`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/+/${KEY}/packets`, KEY), 'string');
    assert.equal(typeof checkPublishTopic(`meshcore/${'A'.repeat(300)}/${KEY}/packets`, KEY), 'string');
  });
});

describe('checkSubscribeTopic', () => {
  it('allows normal subscriber wildcard filters and lowers maxSubscriptions', () => {
    assert.ok(MAX_SUBSCRIPTIONS <= 200 && MAX_SUBSCRIPTIONS >= 50);
    for (const filter of [
      'meshcore/+/+/packets',
      'meshcore/+/+/status',
      'meshcore/+/+/internal',
      'meshcore/+/+/serial/responses',
      'meshcore/#',
      '$SYS/#',
    ]) {
      assert.equal(checkSubscribeTopic(filter, false), undefined);
    }
  });

  it('rejects topic filters longer than MAX_TOPIC_LENGTH or containing control/NUL chars', () => {
    const tooLong = `meshcore/${'A'.repeat(MAX_TOPIC_LENGTH)}/packets`;
    assert.equal(typeof checkSubscribeTopic(tooLong, false), 'string');
    assert.equal(typeof checkSubscribeTopic(tooLong, true, KEY), 'string');

    for (const bad of [
      `meshcore/SEA/${KEY}/serial/commands\0`,
      `meshcore/SEA/${KEY}/serial/commands\n`,
      `meshcore/SEA\r/${KEY}/serial/commands`,
      `meshcore/+/+/packets\x1f`,
      `meshcore/+/+/packets\x7f`,
    ]) {
      assert.equal(typeof checkSubscribeTopic(bad, false), 'string');
      assert.equal(typeof checkSubscribeTopic(bad, true, KEY), 'string');
    }
  });

  it('validates publisher IATA segment, allows + only in location segment, and rejects non-serial/commands topics', () => {
    assert.equal(checkSubscribeTopic(`meshcore/SEA/${KEY}/serial/commands`, true, KEY), undefined);
    assert.equal(checkSubscribeTopic(`meshcore/test/${KEY}/serial/commands`, true, KEY), undefined);
    assert.equal(checkSubscribeTopic(`meshcore/PDX/${KEY.toLowerCase()}/serial/commands`, true, KEY), undefined);
    // '+' is allowed only in segment 1 (location) for the publisher's own serial/commands topic
    assert.equal(checkSubscribeTopic(`meshcore/+/${KEY}/serial/commands`, true, KEY), undefined);

    // Invalid IATA / placeholder / lowercase / oversized segment / disallowed wildcards
    assert.equal(typeof checkSubscribeTopic(`meshcore/XXX/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/QQQ/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/sea/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/${'X'.repeat(65000)}/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/#/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/++/${KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/SEA/+/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/SEA/${KEY}/+/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/SEA/${KEY}/serial/+`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/+/${OTHER_KEY}/serial/commands`, true, KEY), 'string');

    // Wrong key or wrong topic
    assert.equal(typeof checkSubscribeTopic(`meshcore/SEA/${OTHER_KEY}/serial/commands`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic(`meshcore/SEA/${KEY}/packets`, true, KEY), 'string');
    assert.equal(typeof checkSubscribeTopic('meshcore/#', true, KEY), 'string');
  });

  it('caps publishers at MAX_PUBLISHER_SUBSCRIPTIONS (4) distinct subscriptions', () => {
    assert.equal(MAX_PUBLISHER_SUBSCRIPTIONS, 4);
    const held = new Set<string>();
    const validTopics = [
      `meshcore/SEA/${KEY}/serial/commands`,
      `meshcore/PDX/${KEY}/serial/commands`,
      `meshcore/BOS/${KEY}/serial/commands`,
      `meshcore/test/${KEY}/serial/commands`,
    ];
    for (const topic of validTopics) {
      assert.equal(checkSubscribeTopic(topic, true, KEY, held), undefined);
      held.add(topic);
    }
    // Re-subscribing to an already-held filter still succeeds
    assert.equal(checkSubscribeTopic(validTopics[0], true, KEY, held), undefined);
    // 5th distinct filter is refused
    assert.match(
      checkSubscribeTopic(`meshcore/LAX/${KEY}/serial/commands`, true, KEY, held) ?? '',
      /limit exceeded/i,
    );
  });
});

describe('parseRegions', () => {
  it('means every region when left out', () => {
    assert.deepEqual(parseRegions(undefined), { invalid: [] });
    assert.deepEqual(parseRegions('  '), { invalid: [] });
  });

  it('normalizes codes and reports the ones that are not a region', () => {
    assert.deepEqual(parseRegions('sea, PDX ,TEST,SEA'), { regions: new Set(['SEA', 'PDX', 'test']), invalid: [] });
    assert.deepEqual(parseRegions('SEA,XXX,seattle'), { regions: new Set(['SEA']), invalid: ['XXX', 'seattle'] });
  });

  it('allows nothing when no entry is valid', () => {
    assert.deepEqual(parseRegions('seattle'), { regions: new Set(), invalid: ['seattle'] });
    assert.deepEqual(parseRegions(','), { regions: new Set(), invalid: [] });
  });
});

describe('parseTopicRule and topicMatches', () => {
  const matches = (rule: string, topic: string) => topicMatches(parseTopicRule(rule), topic.split('/'));

  it('matches single values, + and #', () => {
    assert.equal(matches('meshcore/+/+/status', `meshcore/SEA/${KEY}/status`), true);
    assert.equal(matches('meshcore/+/+/status', `meshcore/SEA/${KEY}/packets`), false);
    assert.equal(matches('meshcore/+/+', `meshcore/SEA/${KEY}/status`), false);
    assert.equal(matches('meshcore/SEA/#', `meshcore/SEA/${KEY}/status`), true);
    assert.equal(matches('meshcore/SEA/#', `meshcore/PDX/${KEY}/status`), false);
    assert.equal(matches('#', 'anything/at/all'), true);
  });

  it('matches a list of values in any level', () => {
    const rule = 'meshcore/{SEA,PDX}/+/{packets,status}';
    assert.equal(matches(rule, `meshcore/SEA/${KEY}/packets`), true);
    assert.equal(matches(rule, `meshcore/PDX/${KEY}/status`), true);
    assert.equal(matches(rule, `meshcore/LAX/${KEY}/packets`), false);
    assert.equal(matches(rule, `meshcore/SEA/${KEY}/raw`), false);
  });

  it('matches a filter only if it covers all of it', () => {
    assert.equal(matches('meshcore/+/+/raw', 'meshcore/+/+/raw'), true);
    assert.equal(matches('meshcore/+/+/raw', 'meshcore/SEA/+/raw'), true);
    assert.equal(matches('meshcore/LAX/#', 'meshcore/LAX/#'), true);
    assert.equal(matches('meshcore/LAX/#', 'meshcore/+/+/raw'), false);
    assert.equal(matches('meshcore/+/+/raw', 'meshcore/#'), false);
    assert.equal(matches('meshcore/+', 'meshcore/#'), false);
  });

  it('tells whether a filter covers anything a rule allows', () => {
    const overlap = (rule: string, filter: string) => topicsOverlap(parseTopicRule(rule), filter.split('/'));
    for (const filter of ['#', 'meshcore/#', 'meshcore/SEA/#', '+/+/+/+', 'meshcore/+/+/packets', `meshcore/PDX/${KEY}/packets`, 'meshcore/SEA/+/packets/#']) {
      assert.equal(overlap('meshcore/{SEA,PDX}/+/packets', filter), true, filter);
    }
    for (const filter of ['meshcore/LAX/#', 'meshcore/+/+/raw', 'meshcore/SEA', 'meshcore/+/+', 'meshcore/SEA/+/packets/+', '$SYS/#']) {
      assert.equal(overlap('meshcore/{SEA,PDX}/+/packets', filter), false, filter);
    }
    assert.equal(overlap('#', 'meshcore/+/+/raw'), true);
    assert.equal(overlap('meshcore/SEA/#', 'meshcore/SEA'), true);
  });

  it('refuses anything it could misread', () => {
    for (const rule of ['', 'meshcore//status', 'meshcore/#/status', 'meshcore/SEA,PDX/#', 'meshcore/{SEA/#', 'meshcore/{}/#',
      'meshcore/{SEA,}/#', 'meshcore/{SEA,+}/#', 'meshcore/{SEA, PDX}/#', 'meshcore/SEA#', 'meshcore/S+A/#', 'a\u0000b', 'x'.repeat(1025)]) {
      assert.throws(() => parseTopicRule(rule), /invalid topic/, rule);
    }
  });
});
