import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { hasControlChars, parseRegions, parseTopicRule, topicMatches, topicsOverlap } from './topics.js';
import type { TopicRule } from './topics.js';
import { printable } from './log.js';

export enum SubscriberRole {
  ADMIN = 1,           // Full access + can delete retained messages
  FULL_ACCESS = 2,     // Full access, no hidden data
  LIMITED = 3          // All access but with hidden/sensitive data filtered
}

const ROLE_NAMES = {
  [SubscriberRole.ADMIN]: 'admin',
  [SubscriberRole.FULL_ACCESS]: 'full_access',
  [SubscriberRole.LIMITED]: 'limited',
};

export interface Subscriber {
  role: SubscriberRole;
  maxConnections: number;
  passwords: string[]; // "salt:hash", where hash is the hex SHA-256 of salt + password
  allow: TopicRule[];
  deny: TopicRule[];
}

export function hashPassword(password: string, salt = randomBytes(16).toString('hex')): string {
  return `${salt}:${createHash('sha256').update(salt + password).digest('hex')}`;
}

export function acceptsPassword(subscriber: Subscriber, given: string): boolean {
  return subscriber.passwords.some(stored =>
    timingSafeEqual(Buffer.from(hashPassword(given, stored.split(':')[0])), Buffer.from(stored)));
}

/** Whether this subscriber gets messages on a topic, given as its levels. Role 1 gets everything. */
export function mayReceive(subscriber: Subscriber, topic: string[]): boolean {
  if (subscriber.role === SubscriberRole.ADMIN) return true;
  return subscriber.allow.some(rule => topicMatches(rule, topic))
    && !subscriber.deny.some(rule => topicMatches(rule, topic));
}

/** Whether a subscription, given as its levels, can deliver anything to this subscriber */
export function maySubscribe(subscriber: Subscriber, filter: string[]): boolean {
  if (subscriber.role === SubscriberRole.ADMIN) return true;
  return subscriber.allow.some(rule => topicsOverlap(rule, filter))
    && !subscriber.deny.some(rule => topicMatches(rule, filter));
}

/**
 * Read SUBSCRIBER_1, SUBSCRIBER_2, ... up to the first number that is not set.
 * Format: username:password:role:maxConnections:regions
 * Role: 1=admin (full+delete), 2=full_access (no hidden data), 3=limited (filtered data)
 * maxConnections: number for override, D or omit to use default
 * regions: comma-separated IATA codes to receive messages from, omit for every region
 */
export function loadEnvSubscribers(env: NodeJS.ProcessEnv, defaultMaxConnections: number): Map<string, Subscriber> {
  const subscribers = new Map<string, Subscriber>();
  for (let index = 1; env[`SUBSCRIBER_${index}`]; index++) {
    const [username, password, roleText, maxText, regionText] = env[`SUBSCRIBER_${index}`]!.split(':').map(s => s.trim());
    if (!username || !password) {
      console.warn(`[CONFIG] Invalid format for SUBSCRIBER_${index}`);
      continue;
    }

    const roleNumber = parseInt(roleText);
    const role: SubscriberRole = roleNumber in ROLE_NAMES ? roleNumber : SubscriberRole.LIMITED;
    const max = parseInt(maxText);
    const maxConnections = max > 0 ? max : defaultMaxConnections;

    const { regions, invalid } = parseRegions(regionText);
    if (invalid.length > 0) {
      console.warn(`[CONFIG] Ignored invalid regions for ${username}: ${printable(invalid.join(', '))}`);
    }
    const allow: TopicRule[] = !regions ? [['#']] : regions.size > 0 ? [['meshcore', regions, '#']] : [];

    subscribers.set(username, { role, maxConnections, passwords: [hashPassword(password)], allow, deny: [] });
    console.log(`[CONFIG] Loaded subscriber user: ${username} (role: ${ROLE_NAMES[role]}, maxConnections: ${maxConnections}, regions: ${regions ? [...regions].join(', ') || 'none' : 'all'})`);
  }
  return subscribers;
}

/** Parse a subscriber list. Throws if any part of it is wrong, so a list is used whole or not at all. */
export function parseSubscriberList(text: string, defaultMaxConnections: number): { version: string; subscribers: Map<string, Subscriber> } {
  let list: any;
  try {
    list = JSON.parse(text);
  } catch {
    throw new Error('not valid JSON'); // The original message can quote the list
  }
  if (typeof list?.version !== 'string' || !/^[\w.:-]{1,64}$/.test(list.version)) throw new Error('invalid version');
  if (!Array.isArray(list.subscribers)) throw new Error('subscribers must be a list');

  const subscribers = new Map<string, Subscriber>();
  list.subscribers.forEach((entry: any, index: number) => {
    const fail = (problem: string): never => {
      throw new Error(`subscriber ${index + 1}: ${problem}`);
    };
    const strings = (field: string): string[] => {
      const value = entry[field] ?? [];
      return Array.isArray(value) && value.every(item => typeof item === 'string') ? value : fail(`${field} must be a list of strings`);
    };

    const username = entry?.username;
    if (typeof username !== 'string' || !/^[^\s:/]{1,64}$/.test(username) || hasControlChars(username) || username.startsWith('v1_')) {
      return fail('invalid username');
    }
    if (subscribers.has(username)) fail('username is listed twice');
    if (entry.role !== SubscriberRole.FULL_ACCESS && entry.role !== SubscriberRole.LIMITED) fail('role must be 2 or 3');
    const maxConnections = entry.maxConnections ?? defaultMaxConnections;
    if (!Number.isInteger(maxConnections) || maxConnections < 1) fail('invalid maxConnections');
    const passwords = strings('passwords');
    if (!passwords.every(stored => /^[\w-]{16,64}:[0-9a-f]{64}$/.test(stored))) fail('invalid password hash');

    subscribers.set(username, {
      role: entry.role,
      maxConnections,
      passwords,
      allow: strings('allow').map(parseTopicRule),
      deny: strings('deny').map(parseTopicRule),
    });
  });
  return { version: list.version, subscribers };
}

/**
 * Who may log in as a subscriber: the SUBSCRIBER_N entries, or a list an admin sent.
 * A list replaces every entry except those with role 1, and is kept on disk for the next start.
 */
export class Subscribers {
  /** Version of the list in use, or null when the SUBSCRIBER_N entries are */
  version: string | null = null;
  /** Why the last list was refused or not saved */
  error: string | undefined;
  private list?: Map<string, Subscriber>;

  constructor(
    private readonly env: Map<string, Subscriber>,
    private readonly path: string,
    private readonly defaultMaxConnections: number,
  ) {
    try {
      this.use(readFileSync(path, 'utf-8'));
      console.log(`[SUBSCRIBERS] Loaded ${path}: ${this.list!.size} subscribers, version ${this.version}`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
      this.error = `Could not load ${path}: ${(error as Error).message}`;
      console.error(`[SUBSCRIBERS] ${printable(this.error)} (using SUBSCRIBER_N)`);
    }
  }

  get(username: string): Subscriber | undefined {
    const own = this.env.get(username);
    return this.list && own?.role !== SubscriberRole.ADMIN ? this.list.get(username) : own;
  }

  /** Switch to a list, or back to the SUBSCRIBER_N entries if it is empty. Returns whether that worked. */
  replace(text: string): boolean {
    try {
      if (text) {
        this.use(text);
      } else {
        this.list = undefined;
        this.version = null;
      }
      this.error = undefined;
    } catch (error) {
      this.error = `List refused: ${(error as Error).message}`;
      console.error(`[SUBSCRIBERS] ${printable(this.error)} (keeping version ${this.version})`);
      return false;
    }
    console.log(`[SUBSCRIBERS] ${this.list ? `Using a list of ${this.list.size} subscribers, version ${this.version}` : 'Using SUBSCRIBER_N'}`);

    try {
      if (text) {
        const temporary = `${this.path}.tmp`;
        writeFileSync(temporary, text, { mode: 0o600 });
        renameSync(temporary, this.path);
      } else {
        rmSync(this.path, { force: true });
      }
    } catch (error) {
      this.error = `Could not save the list: ${(error as Error).message}`;
      console.error(`[SUBSCRIBERS] ${printable(this.error)}`);
    }
    return true;
  }

  private use(text: string): void {
    const { version, subscribers } = parseSubscriberList(text, this.defaultMaxConnections);
    for (const [username, { role }] of this.env) {
      if (role === SubscriberRole.ADMIN && subscribers.has(username)) throw new Error(`${username} is an admin`);
    }
    this.list = subscribers;
    this.version = version;
  }
}
