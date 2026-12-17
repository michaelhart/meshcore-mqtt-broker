import { Readable } from 'node:stream';

interface StoredPacket {
  topic: string;
  payload: Buffer | string;
  [field: string]: any;
}

interface ClientRef {
  id: string;
}

/**
 * A result that is ready right now, for the steps Aedes takes between numbering
 * a message and delivering it. Aedes drops a message that reaches a subscriber
 * after a higher-numbered one, and with a real promise another message published
 * in the same turn would get ahead.
 */
function ready<T>(value: T): PromiseLike<T> {
  return {
    then: (onReady: any) => onReady(value),
  };
}

function lastLevel(topic: string): string {
  return topic.slice(topic.lastIndexOf('/') + 1);
}

/** MQTT topic filter match ('+' is one level, '#' is the rest). Retained topics never start with '$'. */
function topicMatches(filter: string[], topic: string): boolean {
  const levels = topic.split('/');
  for (let i = 0; i < filter.length; i++) {
    if (filter[i] === '#') return true;
    if (i >= levels.length) return false;
    if (filter[i] !== '+' && filter[i] !== levels[i]) return false;
  }
  return filter.length === levels.length;
}

/**
 * In-memory store for Aedes, for a broker that carries a live feed.
 *
 * Every session is a clean session (see preConnect in server.ts), so nothing is
 * queued for clients that are away. The stock store keeps an unlimited queue per
 * persistent session, and one that never comes back grows for as long as the
 * process runs.
 */
export class MemoryStore {
  private retained = new Map<string, StoredPacket>();
  // How many retained topics end in each level ("internal", ...). Lets a
  // subscription to .../packets skip the scan over every retained topic.
  private retainedByLastLevel = new Map<string, number>();
  private incoming = new Map<string, Map<number, StoredPacket>>();
  private wills = new Map<string, StoredPacket>();
  private brokerId = '';

  async setup(broker: { id: string }): Promise<void> {
    this.brokerId = broker.id;
  }

  async destroy(): Promise<void> {
    this.retained.clear();
    this.retainedByLastLevel.clear();
  }

  get retainedCount(): number {
    return this.retained.size;
  }

  // --- Retained messages ---

  storeRetained(packet: StoredPacket): PromiseLike<void> {
    const { topic } = packet;
    if (packet.payload.length === 0) {
      this.deleteRetained(topic);
      return ready(undefined);
    }
    if (!this.retained.has(topic)) {
      const level = lastLevel(topic);
      this.retainedByLastLevel.set(level, (this.retainedByLastLevel.get(level) || 0) + 1);
    }
    this.retained.set(topic, { ...packet });
    return ready(undefined);
  }

  deleteRetained(topic: string): void {
    if (!this.retained.delete(topic)) return;
    const level = lastLevel(topic);
    const left = this.retainedByLastLevel.get(level)! - 1;
    if (left > 0) {
      this.retainedByLastLevel.set(level, left);
    } else {
      this.retainedByLastLevel.delete(level);
    }
  }

  createRetainedStream(pattern: string): Readable {
    return this.createRetainedStreamCombi([pattern]);
  }

  createRetainedStreamCombi(patterns: string[]): Readable {
    return Readable.from(this.matchRetained(patterns));
  }

  private *matchRetained(patterns: string[]): Generator<StoredPacket> {
    for (const pattern of patterns) {
      const level = lastLevel(pattern);
      if (level !== '+' && level !== '#' && !this.retainedByLastLevel.has(level)) continue;

      const filter = pattern.split('/');
      for (const [topic, packet] of this.retained) {
        if (topicMatches(filter, topic)) yield packet;
      }
    }
  }

  // --- Last-will messages ---

  async putWill(client: ClientRef, packet: StoredPacket): Promise<void> {
    packet.brokerId = this.brokerId;
    packet.clientId = client.id;
    this.wills.set(client.id, packet);
  }

  async getWill(client: ClientRef): Promise<StoredPacket | undefined> {
    return this.wills.get(client.id);
  }

  async delWill(client: ClientRef): Promise<StoredPacket | undefined> {
    const will = this.wills.get(client.id);
    this.wills.delete(client.id);
    return will;
  }

  streamWill(brokers: Record<string, unknown> = {}): Readable {
    return Readable.from([...this.wills.values()].filter(will => !brokers[will.brokerId]));
  }

  // --- QoS 2 messages that are waiting for their release ---

  async incomingStorePacket(client: ClientRef, packet: StoredPacket): Promise<void> {
    let packets = this.incoming.get(client.id);
    if (!packets) {
      packets = new Map();
      this.incoming.set(client.id, packets);
    }
    packets.set(packet.messageId, packet);
  }

  async incomingGetPacket(client: ClientRef, packet: StoredPacket): Promise<StoredPacket> {
    const stored = this.incoming.get(client.id)?.get(packet.messageId);
    if (!stored) throw new Error('no such packet');
    return stored;
  }

  async incomingDelPacket(client: ClientRef, packet: StoredPacket): Promise<void> {
    if (!this.incoming.get(client.id)?.delete(packet.messageId)) throw new Error('no such packet');
  }

  async cleanIncoming(client: ClientRef): Promise<void> {
    this.incoming.delete(client.id);
  }

  // --- Persistent sessions and offline queues: none, by design ---

  async addSubscriptions(): Promise<void> {}
  async removeSubscriptions(): Promise<void> {}
  async cleanSubscriptions(): Promise<void> {}
  async subscriptionsByClient(): Promise<never[]> { return []; }
  subscriptionsByTopic(): PromiseLike<never[]> { return ready([]); }
  async countOffline() { return { subsCount: 0, clientsCount: 0 }; }
  async outgoingEnqueue(): Promise<void> {}
  outgoingEnqueueCombi(): PromiseLike<void> { return ready(undefined); }
  async outgoingUpdate(): Promise<void> {}
  async outgoingClearMessageId(): Promise<undefined> { return undefined; }
  outgoingStream(): Readable { return Readable.from([]); }
  getClientList(): Readable { return Readable.from([]); }
}
