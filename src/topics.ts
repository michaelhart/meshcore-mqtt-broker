import { getAirportInfo } from 'airport-utils';

export const MAX_TOPIC_LENGTH = 256;
export const MAX_TOPIC_LEVELS = 8;
export const MAX_SUBSCRIPTIONS = 200;
export const MAX_PUBLISHER_SUBSCRIPTIONS = 4;

export const ALLOWED_PUBLISHER_SUBTOPICS = new Set([
  'packets',
  'status',
  'raw',
  'serial/responses',
]);

/** A publish topic that passed every check */
export interface PublishTopic {
  topic: string;       // Normalized
  location: string;
  subtopic: string;
}

const knownLocations = new Map<string, boolean>();

export function isValidIATACode(code: string): boolean {
  let valid = knownLocations.get(code);
  if (valid === undefined) {
    try {
      getAirportInfo(code);
      valid = true;
    } catch {
      valid = false;
    }
    knownLocations.set(code, valid); // At most 26^3 entries: callers check the format first
  }
  return valid;
}

/** Whether a string contains any control character (including NUL, CR, LF, DEL) */
export function hasControlChars(text: string): boolean {
  return /\p{Cc}/u.test(text);
}

/** Validate the IATA/location segment of a meshcore topic ("test" or a valid 3-letter IATA code) */
export function validateLocation(raw: string): { location: string; error?: undefined } | { location?: undefined; error: string } {
  if (raw === 'XXX') {
    return { error: 'XXX is a placeholder - please configure your actual IATA location code' };
  }
  if (raw.toLowerCase() === 'test') {
    return { location: 'test' };
  }
  if (!/^[A-Z]{3}$/.test(raw)) {
    return { error: 'Location must be exactly 3 uppercase letters (e.g., SEA, PDX, BOS) or "test"' };
  }
  if (!isValidIATACode(raw)) {
    return { error: 'Location must be a valid IATA international airport code or "test"' };
  }
  return { location: raw };
}

/**
 * Parse a subscriber's comma-separated region list. Undefined means every region. Entries that
 * are not a region are returned as invalid, so a list with only mistakes allows nothing.
 */
export function parseRegions(text: string | undefined): { regions?: Set<string>; invalid: string[] } {
  if (!text?.trim()) return { invalid: [] };
  const entries = text.split(',').map(entry => entry.trim()).filter(Boolean);
  const regions = new Set<string>();
  const invalid: string[] = [];
  for (const entry of entries) {
    const { location } = validateLocation(entry.toUpperCase());
    if (location === undefined) invalid.push(entry);
    else regions.add(location);
  }
  return { regions, invalid };
}

/** Check a publisher's publish topic. Returns the normalized topic, or why it is refused. */
export function checkPublishTopic(topic: string, publicKey: string): PublishTopic | string {
  // Required format: meshcore/{IATA}/{PUBLIC_KEY}/{packets|status|raw|serial/responses}
  if (!topic.startsWith('meshcore/')) {
    return 'Publishers can only publish to meshcore/* topics';
  }
  if (topic.length > MAX_TOPIC_LENGTH) {
    return 'Topic is too long';
  }
  if (/[+#]/.test(topic)) {
    return 'Topic must not contain wildcards';
  }
  if (hasControlChars(topic)) {
    return 'Topic must not contain control characters';
  }

  const topicParts = topic.split('/').map(part => part.trim());
  if (topicParts.length < 4) {
    return 'Topic must be meshcore/IATA/PUBKEY/subtopic format (4 parts required)';
  }
  if (topicParts.length > MAX_TOPIC_LEVELS) {
    return 'Topic is too long';
  }

  const loc = validateLocation(topicParts[1]);
  if (loc.location === undefined) {
    return loc.error;
  }

  const topicPublicKey = topicParts[2].toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(topicPublicKey)) {
    return 'Public key in topic must be 64 hex characters';
  }
  if (topicPublicKey !== publicKey) {
    return 'Public key in topic must match authenticated public key';
  }

  const subtopic = topicParts.slice(3).join('/');
  if (!ALLOWED_PUBLISHER_SUBTOPICS.has(subtopic)) {
    return `Publishers cannot publish to ${subtopic}`;
  }

  // Normalizing prevents duplicate topics with different casing (e.g., 7553b337... vs 7553B337...)
  return { topic: `meshcore/${loc.location}/${publicKey}/${subtopic}`, location: loc.location, subtopic };
}

/** Check a subscription filter. Returns why it is refused, or undefined if allowed. */
export function checkSubscribeTopic(
  topic: string,
  isPublisher: boolean,
  publicKey?: string,
  existingSubscriptions?: ReadonlySet<string>,
): string | undefined {
  if (topic.length > MAX_TOPIC_LENGTH) {
    return 'Topic filter is too long';
  }
  if (hasControlChars(topic)) {
    return 'Topic filter must not contain control characters';
  }
  if (!isPublisher) {
    return undefined;
  }

  // Publisher clients cannot subscribe (publish-only) - EXCEPT their own serial/commands topic
  // for remote serial access. Topic format: meshcore/{IATA}/{PUBLIC_KEY}/serial/commands
  const parts = topic.split('/');
  if (parts.length !== 5 || parts[0] !== 'meshcore' || parts[3] !== 'serial' || parts[4] !== 'commands'
      || !publicKey || parts[2].toUpperCase() !== publicKey) {
    return 'Publisher clients are publish-only';
  }

  // Allow '+' only in segment 1 (location) so an observer can receive serial commands across regions
  if (parts[1] !== '+') {
    const loc = validateLocation(parts[1]);
    if (loc.location === undefined) {
      return loc.error;
    }
  }

  if (existingSubscriptions && !existingSubscriptions.has(topic) && existingSubscriptions.size >= MAX_PUBLISHER_SUBSCRIPTIONS) {
    return `Publisher subscription limit exceeded (max ${MAX_PUBLISHER_SUBSCRIPTIONS})`;
  }

  return undefined;
}
