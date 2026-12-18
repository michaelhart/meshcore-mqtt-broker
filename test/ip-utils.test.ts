import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DEFAULT_TRUSTED_PROXIES, ProxyTrust } from '../src/ip-utils.js';
import { rateLimitKey } from '../src/rate-limiter.js';

describe('ProxyTrust.clientIP', () => {
  const trust = new ProxyTrust(DEFAULT_TRUSTED_PROXIES);

  it('takes CF-Connecting-IP from a trusted proxy (Docker bridge gateway, loopback)', () => {
    assert.equal(trust.clientIP('172.17.0.1', { 'cf-connecting-ip': '203.0.113.7' }), '203.0.113.7');
    assert.equal(trust.clientIP('::ffff:172.17.0.1', { 'cf-connecting-ip': '2001:db8::1' }), '2001:db8::1');
    assert.equal(trust.clientIP('127.0.0.1', { 'cf-connecting-ip': '198.51.100.2' }), '198.51.100.2');
    assert.equal(trust.clientIP('::1', { 'cf-connecting-ip': '198.51.100.2' }), '198.51.100.2');
  });

  it('ignores forwarding headers from a peer that is not a trusted proxy', () => {
    const forwarded = { 'cf-connecting-ip': '10.0.0.1', 'x-forwarded-for': '10.0.0.1', 'x-real-ip': '10.0.0.1' };
    assert.equal(trust.clientIP('203.0.113.9', forwarded), '203.0.113.9');
    assert.equal(trust.clientIP('::ffff:203.0.113.9', forwarded), '203.0.113.9');
    // Peers on other private networks are counted by their own address
    assert.equal(trust.clientIP('10.77.0.12', forwarded), '10.77.0.12');
    assert.equal(trust.clientIP('192.168.1.5', forwarded), '192.168.1.5');
    assert.equal(trust.clientIP('100.64.1.1', forwarded), '100.64.1.1');
    assert.equal(trust.clientIP('fd00::5', forwarded), 'fd00::5');
  });

  it('uses the proxy address when a trusted proxy names no client', () => {
    assert.equal(trust.clientIP('172.17.0.1', {}), '172.17.0.1');
    assert.equal(trust.clientIP(undefined, {}), 'unknown');
  });

  it('ignores a CF-Connecting-IP that is not one address', () => {
    assert.equal(trust.clientIP('172.17.0.1', { 'cf-connecting-ip': '203.0.113.7, 10.0.0.1' }), '172.17.0.1');
    assert.equal(trust.clientIP('172.17.0.1', { 'cf-connecting-ip': 'not-an-ip' }), '172.17.0.1');
    assert.equal(trust.clientIP('172.17.0.1', { 'cf-connecting-ip': '' }), '172.17.0.1');
  });

  it('never reads X-Forwarded-For or X-Real-IP unless enabled', () => {
    assert.equal(trust.clientIP('172.17.0.1', { 'x-forwarded-for': '203.0.113.7', 'x-real-ip': '203.0.113.8' }), '172.17.0.1');
  });

  it('takes the rightmost X-Forwarded-For entry that is not a trusted proxy, when enabled', () => {
    const xff = new ProxyTrust('127.0.0.1,172.17.0.0/16', true);
    // "10.0.0.1" came from before the proxy; the proxy appended the address it saw
    assert.equal(xff.clientIP('172.17.0.1', { 'x-forwarded-for': '10.0.0.1, 203.0.113.7' }), '203.0.113.7');
    // Trusted hops on the right are skipped
    assert.equal(xff.clientIP('172.17.0.1', { 'x-forwarded-for': '10.0.0.1, 203.0.113.7, 172.17.0.5' }), '203.0.113.7');
    // Several headers count as one list, in order
    assert.equal(xff.clientIP('172.17.0.1', { 'x-forwarded-for': ['10.0.0.1', '198.51.100.4'] }), '198.51.100.4');
    // Something that is not an address where a hop should be: use the peer
    assert.equal(xff.clientIP('172.17.0.1', { 'x-forwarded-for': '203.0.113.7, junk' }), '172.17.0.1');
    // Only trusted hops: the proxy itself
    assert.equal(xff.clientIP('172.17.0.1', { 'x-forwarded-for': '127.0.0.1' }), '172.17.0.1');
    // When TRUST_X_FORWARDED_FOR=true, CF-Connecting-IP is ignored (not preferred)
    assert.equal(xff.clientIP('172.17.0.1', { 'cf-connecting-ip': '198.51.100.9', 'x-forwarded-for': '203.0.113.7' }), '203.0.113.7');
    assert.equal(xff.clientIP('172.17.0.1', { 'cf-connecting-ip': '198.51.100.9' }), '172.17.0.1');
    // And an untrusted peer's header is still ignored
    assert.equal(xff.clientIP('203.0.113.50', { 'x-forwarded-for': '198.51.100.4' }), '203.0.113.50');
  });

  it('trusts only the configured list, which replaces the default', () => {
    const custom = new ProxyTrust('172.17.0.1');
    assert.equal(custom.isTrusted('172.17.0.1'), true);
    assert.equal(custom.isTrusted('172.17.0.2'), false);
    assert.equal(custom.isTrusted('127.0.0.1'), false);
    assert.equal(custom.clientIP('172.18.0.1', { 'cf-connecting-ip': '203.0.113.7' }), '172.18.0.1');
    const v6 = new ProxyTrust('2001:db8:1::/48');
    assert.equal(v6.isTrusted('2001:db8:1:ffff::1'), true);
    assert.equal(v6.isTrusted('2001:db8:2::1'), false);
  });

  it('refuses an invalid trusted proxy setting', () => {
    assert.throws(() => new ProxyTrust('not-an-ip'));
    assert.throws(() => new ProxyTrust('10.0.0.0/33'));
    assert.throws(() => new ProxyTrust('2001:db8::/129'));
    assert.throws(() => new ProxyTrust('10.0.0.0/abc'));
    assert.throws(() => new ProxyTrust('127.0.0.1/'));
    assert.throws(() => new ProxyTrust('::1/'));
    assert.throws(() => new ProxyTrust('0.0.0.0/0'));
    assert.throws(() => new ProxyTrust('::/0'));
    assert.throws(() => new ProxyTrust('127.0.0.1/0'));
    assert.throws(() => new ProxyTrust('10.0.0.0/ 8'));
    assert.throws(() => new ProxyTrust('10.0.0.0/+8'));
    assert.throws(() => new ProxyTrust('10.0.0.0/-1'));
    assert.throws(() => new ProxyTrust('10.0.0.0/8/8'));
  });
});

describe('rateLimitKey (IPv6 grouping)', () => {
  it('counts a whole IPv6 /64 as one address', () => {
    assert.equal(rateLimitKey('2001:db8:1:2:aaaa::1'), '2001:db8:1:2::/64');
    assert.equal(rateLimitKey('2001:db8:1:2:bbbb:cccc:dddd:eeee'), '2001:db8:1:2::/64');
    assert.equal(rateLimitKey('2001:0db8:0001:0002::9'), '2001:db8:1:2::/64');
    assert.equal(rateLimitKey('2001:db8::1'), '2001:db8:0:0::/64');
    assert.notEqual(rateLimitKey('2001:db8:1:3::1'), rateLimitKey('2001:db8:1:2::1'));
  });

  it('keeps IPv4 addresses as they are', () => {
    assert.equal(rateLimitKey('203.0.113.7'), '203.0.113.7');
  });
});
