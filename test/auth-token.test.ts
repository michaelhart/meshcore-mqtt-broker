import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, it } from 'node:test';
import { verifyAuthToken } from '../src/auth-token.js';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const publicKeyHex = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex').toUpperCase();

function makeToken(claims: Record<string, unknown>): string {
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const signed = `${part({ alg: 'Ed25519', typ: 'JWT' })}.${part({ publicKey: publicKeyHex, ...claims })}`;
  return `${signed}.${sign(null, Buffer.from(signed), privateKey).toString('hex')}`;
}

const NOW = 1_800_000_000;
const HOUR = 3600;
const DAY = 24 * HOUR;

describe('verifyAuthToken iat checks', () => {
  it('accepts a normal token', () => {
    const { payload, error } = verifyAuthToken(makeToken({ iat: NOW, exp: NOW + HOUR }), publicKeyHex, { now: NOW });
    assert.equal(error, undefined);
    assert.equal(payload?.publicKey, publicKeyHex);
  });

  it('refuses an iat further ahead than AUTH_MAX_IAT_AHEAD_SECONDS', () => {
    const options = { now: NOW, maxIatAheadSeconds: 300 };
    assert.match(verifyAuthToken(makeToken({ iat: NOW + 301, exp: NOW + 301 + HOUR }), publicKeyHex, options).error ?? '', /future/);
    // iat a year ahead, lifetime within 7 days of it
    assert.match(verifyAuthToken(makeToken({ iat: NOW + 365 * DAY, exp: NOW + 372 * DAY }), publicKeyHex, options).error ?? '', /future/);
    // Within the allowance
    assert.equal(verifyAuthToken(makeToken({ iat: NOW + 300, exp: NOW + 300 + HOUR }), publicKeyHex, options).error, undefined);
  });

  it('never refuses a device whose clock is behind for its iat', () => {
    const options = { now: NOW, maxIatAheadSeconds: 300 };
    // Clock two days behind, token valid for 7 days from its iat: still unexpired here
    assert.equal(verifyAuthToken(makeToken({ iat: NOW - 2 * DAY, exp: NOW + 5 * DAY }), publicKeyHex, options).error, undefined);
    // Behind by more than the token lifetime: expired, as before this check existed
    assert.equal(verifyAuthToken(makeToken({ iat: NOW - 2 * DAY, exp: NOW - DAY }), publicKeyHex, options).error, 'token expired');
  });

  it('allows any iat when the setting is 0 or missing (devices whose clock runs ahead)', () => {
    const token = makeToken({ iat: NOW + 30 * DAY, exp: NOW + 31 * DAY });
    assert.equal(verifyAuthToken(token, publicKeyHex, { now: NOW }).error, undefined);
    assert.equal(verifyAuthToken(token, publicKeyHex, { now: NOW, maxIatAheadSeconds: 0 }).error, undefined);
  });

  it('still checks lifetime and signature', () => {
    assert.equal(verifyAuthToken(makeToken({ iat: NOW, exp: NOW + 8 * DAY }), publicKeyHex, { now: NOW }).error, 'token lifetime is more than 7 days');
    const token = makeToken({ iat: NOW, exp: NOW + HOUR });
    const tampered = token.slice(0, -2) + (token.endsWith('00') ? '11' : '00');
    assert.equal(verifyAuthToken(tampered, publicKeyHex, { now: NOW }).error, 'invalid signature');
  });
});
