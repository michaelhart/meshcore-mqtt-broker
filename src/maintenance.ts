/** Minimal view of a publisher stream for token-expiry sweeps */
export interface ManagedStream {
  client?: {
    session?: {
      type: string;
      tokenPayload?: { exp: number };
    };
  };
  closeReason: string;
  closeDelayMs: number;
  destroy(): unknown;
}

/**
 * Disconnect publisher sessions whose login token expiry (exp, Unix seconds) has passed.
 * Disabled unless enabled is true. Returns how many sessions were closed.
 */
export function disconnectExpiredPublishers(
  streams: Iterable<ManagedStream>,
  nowSeconds = Math.floor(Date.now() / 1000),
  enabled = true,
): number {
  if (!enabled) return 0;
  let closed = 0;
  for (const stream of streams) {
    const session = stream.client?.session;
    if (session?.type !== 'publisher' || !session.tokenPayload) continue;
    if (nowSeconds > session.tokenPayload.exp) {
      stream.closeReason ||= 'token expired';
      stream.closeDelayMs = 0;
      stream.destroy();
      closed++;
    }
  }
  return closed;
}

/**
 * Remove retained /internal topics for any publisher public key currently in the blocklist.
 * Returns how many retained topics were deleted.
 */
export function purgeBlockedRetained(
  internalTopics: Map<string, string>,
  isBlockedKey: (publicKey: string) => boolean,
  deleteRetained: (topic: string) => void,
): number {
  let removed = 0;
  for (const [publicKey, topic] of [...internalTopics.entries()]) {
    if (isBlockedKey(publicKey)) {
      internalTopics.delete(publicKey);
      deleteRetained(topic);
      removed++;
    }
  }
  return removed;
}
