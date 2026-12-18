import { appendFile, rename, stat } from 'node:fs/promises';
import { normalizeAddress } from './ip-utils.js';
import { rateLimitKey } from './rate-limiter.js';

/**
 * A record of every attempt the blocklist refused: which key, from which address, when,
 * with what the client sent about itself. Kept so the addresses a blocked key comes back
 * from can be found and tied together later. One JSON object per line.
 *
 * The same (kind, key, address) is written at most once per window; repeats in between are
 * counted and written with the next line for it. The first time a key is seen from an
 * address in this run is also logged.
 */

export type BlocklistHitKind = 'login' | 'connection' | 'disconnected';

export interface BlocklistHit {
  kind: BlocklistHitKind;
  ip: string;
  /** Publisher public key, uppercase */
  key?: string;
  /** Claims of the token the client sent (decoded, not verified) */
  claims?: Record<string, unknown>;
  country?: string;
  userAgent?: string;
}

const MAX_TRACKED = 100_000;
const MAX_CLAIMS = 24;
const MAX_TEXT = 200;

/** The payload of a JWT as sent (not verified), its plain fields only, bounded */
export function tokenClaims(token: unknown): Record<string, unknown> | undefined {
  if (typeof token !== 'string') return undefined;
  const part = token.split('.')[1];
  if (!part || part.length > 8192) return undefined;
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    return undefined;
  }
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return undefined;
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(payload).slice(0, MAX_CLAIMS)) {
    if (typeof value === 'string') out[name.slice(0, 40)] = value.slice(0, MAX_TEXT);
    else if (typeof value === 'number' || typeof value === 'boolean' || value === null) out[name.slice(0, 40)] = value;
  }
  return out;
}

export class BlocklistHits {
  private lastWritten = new Map<string, number>();
  private repeats = new Map<string, number>();
  private seenPairs = new Set<string>();
  private queue: string[] = [];
  private writing = false;
  written = 0;

  constructor(
    readonly path: string,
    private readonly windowMs = 10 * 60_000,
    private readonly log: (line: string) => void = console.log,
    private readonly now: () => number = Date.now,
    private readonly maxBytes = 100 * 1024 * 1024,
    private readonly maxTracked = MAX_TRACKED,
  ) {}

  /** Records a refusal; returns true when a line is written for it */
  record(hit: BlocklistHit): boolean {
    const addressKey = rateLimitKey(normalizeAddress(hit.ip));
    const id = `${hit.kind}|${hit.key ?? ''}|${addressKey}`;
    const at = this.now();
    const last = this.lastWritten.get(id);
    if (last !== undefined && at - last < this.windowMs) {
      if (!this.repeats.has(id) && this.repeats.size >= this.maxTracked) this.prune(at);
      this.repeats.set(id, (this.repeats.get(id) ?? 0) + 1);
      return false;
    }
    const repeated = this.repeats.get(id) ?? 0;
    this.repeats.delete(id);
    if (this.lastWritten.size >= this.maxTracked) this.prune(at);
    this.lastWritten.set(id, at);

    const pair = `${hit.key ?? '-'}|${addressKey}`;
    if (!this.seenPairs.has(pair)) {
      if (this.seenPairs.size >= this.maxTracked) this.seenPairs.clear();
      this.seenPairs.add(pair);
      this.log(hit.key
        ? `[BLOCKLIST] Blocked key ${hit.key.substring(0, 8)} from ${hit.ip} (${hit.kind})`
        : `[BLOCKLIST] Blocked address ${hit.ip} (${hit.kind})`);
    }

    const line: Record<string, unknown> = { at: new Date(at).toISOString(), kind: hit.kind, ip: hit.ip };
    if (hit.key) line.key = hit.key;
    if (hit.country) line.country = hit.country.slice(0, 8);
    if (hit.userAgent) line.userAgent = hit.userAgent.slice(0, MAX_TEXT);
    if (hit.claims && Object.keys(hit.claims).length > 0) line.claims = hit.claims;
    if (repeated > 0) line.repeatsSinceLastLine = repeated;
    this.queue.push(JSON.stringify(line) + '\n');
    void this.flush();
    return true;
  }

  /** Number of repeat counters currently held in memory */
  get trackedRepeats(): number {
    return this.repeats.size;
  }

  /** Resolves when every recorded line has been written (or failed) */
  async idle(): Promise<void> {
    while (this.writing || this.queue.length > 0) await new Promise(resolve => setTimeout(resolve, 5));
  }

  private prune(at: number): void {
    for (const [id, when] of this.lastWritten) {
      if (at - when >= this.windowMs) {
        this.lastWritten.delete(id);
        this.repeats.delete(id);
      }
    }
    if (this.lastWritten.size >= this.maxTracked) {
      this.lastWritten.clear();
      this.repeats.clear();
    }
    if (this.repeats.size >= this.maxTracked) {
      this.repeats.clear();
    }
  }

  private async flush(): Promise<void> {
    if (this.writing) return;
    this.writing = true;
    try {
      while (this.queue.length > 0) {
        const batch = this.queue.splice(0, this.queue.length).join('');
        try {
          const size = await stat(this.path).then(s => s.size, () => 0);
          if (size > this.maxBytes) await rename(this.path, `${this.path}.1`).catch(() => undefined);
          await appendFile(this.path, batch);
          this.written += batch.split('\n').length - 1;
        } catch (error) {
          this.log(`[BLOCKLIST] Could not write ${this.path}: ${(error as Error).message}`);
        }
      }
    } finally {
      this.writing = false;
    }
  }
}
