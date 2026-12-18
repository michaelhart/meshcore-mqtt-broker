import { readFileSync, statSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { normalizeAddress } from './ip-utils.js';

/** How often the blocklist file is checked for changes */
export const BLOCKLIST_RELOAD_MS = 60000;

export interface BlocklistCounts {
  keys: number;
  ipv4: number;
  ipv6: number;
  skipped: number;
}

export interface ParsedBlocklist {
  keys: Set<string>;
  addresses: BlockList;
  counts: BlocklistCounts;
  /** Line numbers (from 1) of the lines that were not a key, address or range */
  skippedLines: number[];
}

/**
 * Read a blocklist: one entry per line, `#` starts a comment, blank lines are ignored.
 * An entry is a public key (64 hex characters, any case), an IPv4 or IPv6 address,
 * or a CIDR range of either. Other lines are skipped and counted.
 */
export function parseBlocklist(text: string): ParsedBlocklist {
  const keys = new Set<string>();
  const addresses = new BlockList();
  const counts: BlocklistCounts = { keys: 0, ipv4: 0, ipv6: 0, skipped: 0 };
  const skippedLines: number[] = [];

  text.split(/\r?\n/).forEach((line, index) => {
    const entry = line.replace(/#.*/, '').trim();
    if (!entry) return;

    if (/^[0-9A-Fa-f]{64}$/.test(entry)) {
      const key = entry.toUpperCase();
      if (!keys.has(key)) {
        keys.add(key);
        counts.keys++;
      }
      return;
    }

    const slash = entry.indexOf('/');
    const address = normalizeAddress(slash === -1 ? entry : entry.slice(0, slash));
    const prefixText = slash === -1 ? undefined : entry.slice(slash + 1);
    const version = isIP(address);
    const maxPrefix = version === 6 ? 128 : 32;
    const prefix = prefixText === undefined ? maxPrefix : /^\d{1,3}$/.test(prefixText) ? Number(prefixText) : NaN;
    if (version === 0 || !(prefix >= 0 && prefix <= maxPrefix)) {
      counts.skipped++;
      skippedLines.push(index + 1);
      return;
    }
    try {
      addresses.addSubnet(address, prefix, version === 6 ? 'ipv6' : 'ipv4');
    } catch {
      counts.skipped++;
      skippedLines.push(index + 1);
      return;
    }
    if (version === 6) counts.ipv6++;
    else counts.ipv4++;
  });

  return { keys, addresses, counts, skippedLines };
}

/**
 * Public keys and client addresses the broker refuses, read from a file.
 * A missing file is an empty list. A file that cannot be read keeps the last list.
 */
export class Blocklist {
  private keys = new Set<string>();
  private addresses = new BlockList();
  private hasAddresses = false;
  private signature: string | undefined;
  private lastError = '';
  private timer?: NodeJS.Timeout;

  constructor(readonly path: string, private readonly log: (line: string) => void = console.log) {}

  /** Whether this public key (any case) is blocked */
  hasKey(publicKey: string): boolean {
    return this.keys.size > 0 && this.keys.has(publicKey.toUpperCase());
  }

  /** Whether this client address is blocked, directly or by a range */
  hasAddress(address: string): boolean {
    if (!this.hasAddresses) return false;
    const normalized = normalizeAddress(address);
    const version = isIP(normalized);
    return version !== 0 && this.addresses.check(normalized, version === 6 ? 'ipv6' : 'ipv4');
  }

  /**
   * Read the file again if it changed since the last read (by modification time, size
   * and inode). Returns true if the list was replaced. Never throws.
   */
  reload(): boolean {
    try {
      let stats;
      try {
        stats = statSync(this.path);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        if (this.signature === 'missing') return false;
        this.signature = 'missing';
        this.lastError = '';
        this.replace(new Set(), new BlockList(), false);
        this.log(`[BLOCKLIST] ${this.path} not found: nothing is blocked`);
        return true;
      }

      const signature = `${stats.mtimeMs}:${stats.size}:${stats.ino}`;
      if (signature === this.signature) return false;

      const parsed = parseBlocklist(readFileSync(this.path, 'utf-8'));
      this.signature = signature;
      this.lastError = '';
      const { keys, ipv4, ipv6, skipped } = parsed.counts;
      this.replace(parsed.keys, parsed.addresses, ipv4 + ipv6 > 0);
      const skippedDetail = skipped > 0
        ? ` (line${skipped === 1 ? '' : 's'} ${parsed.skippedLines.slice(0, 10).join(', ')}${skipped > 10 ? ', …' : ''})`
        : '';
      this.log(`[BLOCKLIST] Loaded ${this.path}: ${keys} public keys, ${ipv4} IPv4 and ${ipv6} IPv6 addresses or ranges, ${skipped} lines skipped${skippedDetail}`);
      return true;
    } catch (error) {
      const message = (error as Error)?.message ?? String(error);
      if (message !== this.lastError) {
        this.lastError = message;
        this.log(`[BLOCKLIST] Could not read ${this.path}: ${message} (keeping the current list)`);
      }
      return false;
    }
  }

  /** Load now, then check for changes every intervalMs, calling onChange after each new list */
  start(onChange?: () => void, intervalMs = BLOCKLIST_RELOAD_MS): void {
    this.reload();
    this.stop();
    this.timer = setInterval(() => {
      if (!this.reload() || !onChange) return;
      try {
        onChange();
      } catch (error) {
        this.log(`[BLOCKLIST] Error applying the new list: ${(error as Error)?.message ?? String(error)}`);
      }
    }, intervalMs);
    this.timer.unref();
  }

  stop(): void {
    clearInterval(this.timer);
    this.timer = undefined;
  }

  private replace(keys: Set<string>, addresses: BlockList, hasAddresses: boolean): void {
    this.keys = keys;
    this.addresses = addresses;
    this.hasAddresses = hasAddresses;
  }
}
