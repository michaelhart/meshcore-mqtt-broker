import { createPublicKey, verify } from 'node:crypto';

// DER header that turns a raw 32-byte Ed25519 key into an SPKI public key
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** Longest lifetime a token may have. Measured from iat, because some devices' clocks are wrong. */
const MAX_TOKEN_LIFETIME_SECONDS = 7 * 24 * 60 * 60;

export interface AuthTokenPayload {
  publicKey: string;
  iat: number;
  exp: number;
  aud?: string;
  [claim: string]: unknown;
}

export interface AuthTokenOptions {
  /**
   * Refuse a token whose iat is more than this many seconds ahead of our clock.
   * 0 or unset allows any iat, so devices whose clock runs ahead can log in.
   * (A device whose clock is behind is unaffected: its iat is in the past.)
   */
  maxIatAheadSeconds?: number;
  /** The current time in seconds, for tests */
  now?: number;
}

export type AuthTokenResult =
  | { payload: AuthTokenPayload; error?: undefined }
  | { payload?: undefined; error: string };

function decodeJson(part: string): any {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf-8'));
}

/**
 * Check a token made by createAuthToken() in @michaelhart/meshcore-decoder:
 * base64url(header).base64url(payload).hex(signature), signed with Ed25519.
 *
 * Uses Node's built-in Ed25519, which is many times faster than starting a
 * WebAssembly module per login. That matters when every client reconnects at once.
 */
export function verifyAuthToken(token: string, expectedPublicKey: string, options: AuthTokenOptions = {}): AuthTokenResult {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { error: 'malformed token' };
  }
  const [headerPart, payloadPart, signatureHex] = parts;

  let header: any;
  let payload: any;
  try {
    header = decodeJson(headerPart);
    payload = decodeJson(payloadPart);
  } catch {
    return { error: 'malformed token' };
  }

  if (header?.alg !== 'Ed25519' || header?.typ !== 'JWT') {
    return { error: 'unsupported token type' };
  }
  if (typeof payload?.publicKey !== 'string' || typeof payload.iat !== 'number' || !payload.iat) {
    return { error: 'missing claims' };
  }
  if (payload.publicKey.toUpperCase() !== expectedPublicKey.toUpperCase()) {
    return { error: 'token is for another public key' };
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number') {
    return { error: 'token has no expiry (exp)' };
  }
  if (now > payload.exp) {
    return { error: 'token expired' };
  }
  if (payload.exp - payload.iat > MAX_TOKEN_LIFETIME_SECONDS) {
    return { error: 'token lifetime is more than 7 days' };
  }
  // The lifetime is measured from iat, so an iat ahead of our clock moves the expiry with it
  if (options.maxIatAheadSeconds && payload.iat - now > options.maxIatAheadSeconds) {
    return { error: `token issued in the future (iat ${payload.iat - now}s ahead of the broker's clock)` };
  }

  if (!/^[0-9a-f]{128}$/i.test(signatureHex)) {
    return { error: 'invalid signature' };
  }
  try {
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(expectedPublicKey, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    const signed = Buffer.from(`${headerPart}.${payloadPart}`);
    if (!verify(null, signed, key, Buffer.from(signatureHex, 'hex'))) {
      return { error: 'invalid signature' };
    }
  } catch {
    return { error: 'invalid signature' };
  }

  return { payload };
}
