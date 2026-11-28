import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createServer } from 'node:net';
import { spawn, ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import mqttPacket from 'mqtt-packet';
import { derivePeerKeyPair, createPeerJwt } from '../src/peer-crypto.js';
import {
  ALLOWED_CLIENT_SUBTOPICS,
  ClientRateLimiter,
  isClientTopic,
  isValidClientPubkey,
  parseAllowedClientPubkeys,
  validateClientPayload,
  validateClientTopic,
} from '../src/client-topic.js';
import { isForwardableTopic, validatePeerPacket } from '../src/peer-bridge.js';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on('error', reject);
  });
}

interface MqttWsClient {
  ws: WebSocket;
  received: Array<{ topic: string; payload: string; retain: boolean }>;
  publish: (topic: string, payload: string, opts?: { qos?: 0 | 1; retain?: boolean }) => Promise<void>;
  subscribe: (topic: string) => Promise<void>;
  waitForClose: (timeoutMs?: number) => Promise<void>;
  close: () => void;
}

async function connectMqttWsClient(
  url: string,
  clientId: string,
  username: string,
  password: string,
  will?: { topic: string; payload: Buffer; qos: 0 | 1; retain: boolean }
): Promise<MqttWsClient> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, ['mqtt']);
    const parser = mqttPacket.parser({ protocolVersion: 4 });
    const received: Array<{ topic: string; payload: string; retain: boolean }> = [];
    let subWaiter: (() => void) | null = null;
    const pubackWaiters = new Map<number, () => void>();
    let nextMessageId = 1;
    let connected = false;
    let isClosed = false;
    const closeListeners: Array<() => void> = [];

    const timeout = setTimeout(() => {
      ws.terminate();
      reject(new Error(`Timed out connecting MQTT WS client ${clientId} to ${url}`));
    }, 8000);

    ws.on('close', () => {
      isClosed = true;
      for (const fn of closeListeners) fn();
    });

    parser.on('packet', (packet: any) => {
      if (packet.cmd === 'connack') {
        clearTimeout(timeout);
        if (packet.returnCode !== 0) {
          ws.close();
          const err: any = new Error(`CONNACK refused with code ${packet.returnCode} for ${clientId}`);
          err.returnCode = packet.returnCode;
          reject(err);
          return;
        }
        connected = true;
        resolve({
          ws,
          received,
          publish: (topic: string, payload: string, opts?: { qos?: 0 | 1; retain?: boolean }) =>
            new Promise<void>((res, rej) => {
              const qos = opts?.qos ?? 1;
              const retain = opts?.retain ?? false;
              const messageId = qos === 1 ? nextMessageId++ : undefined;
              let ackTimer: NodeJS.Timeout | undefined;

              if (qos === 1 && messageId !== undefined) {
                ackTimer = setTimeout(() => {
                  pubackWaiters.delete(messageId);
                  rej(new Error(`Timed out waiting for PUBACK on ${topic}`));
                }, 4000);
                pubackWaiters.set(messageId, () => {
                  if (ackTimer) clearTimeout(ackTimer);
                  res();
                });
              }

              const buf = mqttPacket.generate({
                cmd: 'publish',
                topic,
                payload: Buffer.from(payload, 'utf-8'),
                qos,
                retain,
                dup: false,
                ...(messageId !== undefined ? { messageId } : {}),
              });

              ws.send(buf, (err) => {
                if (err) {
                  if (ackTimer) clearTimeout(ackTimer);
                  if (messageId !== undefined) pubackWaiters.delete(messageId);
                  rej(err);
                } else if (qos === 0) {
                  res();
                }
              });
            }),
          subscribe: (topic: string) =>
            new Promise<void>((res, rej) => {
              subWaiter = res;
              const buf = mqttPacket.generate({
                cmd: 'subscribe',
                messageId: nextMessageId++,
                subscriptions: [{ topic, qos: 0 }],
              });
              ws.send(buf, (err) => {
                if (err) {
                  subWaiter = null;
                  rej(err);
                }
              });
            }),
          waitForClose: (timeoutMs = 3000) =>
            new Promise<void>((res, rej) => {
              if (isClosed || ws.readyState === WebSocket.CLOSED) {
                res();
                return;
              }
              const timer = setTimeout(() => rej(new Error(`Timed out waiting for ${clientId} to close`)), timeoutMs);
              closeListeners.push(() => {
                clearTimeout(timer);
                res();
              });
            }),
          close: () => {
            try {
              ws.close();
            } catch {}
          },
        });
      } else if (packet.cmd === 'puback') {
        const cb = pubackWaiters.get(packet.messageId);
        if (cb) {
          pubackWaiters.delete(packet.messageId);
          cb();
        }
      } else if (packet.cmd === 'suback') {
        if (subWaiter) {
          const cb = subWaiter;
          subWaiter = null;
          cb();
        }
      } else if (packet.cmd === 'publish') {
        received.push({
          topic: packet.topic,
          payload: packet.payload.toString('utf-8'),
          retain: Boolean(packet.retain),
        });
      }
    });

    ws.on('open', () => {
      const connectPacket: any = {
        cmd: 'connect',
        protocolId: 'MQTT',
        protocolVersion: 4,
        clean: true,
        keepalive: 30,
        clientId,
        username,
        password: Buffer.from(password, 'utf-8'),
      };
      if (will) {
        connectPacket.will = will;
      }
      ws.send(mqttPacket.generate(connectPacket));
    });

    ws.on('message', (data) => {
      const buf = Buffer.isBuffer(data)
        ? data
        : Array.isArray(data)
          ? Buffer.concat(data)
          : Buffer.from(data);
      parser.parse(buf);
    });

    ws.on('error', (err) => {
      if (!connected) {
        clearTimeout(timeout);
        reject(err);
      }
    });
  });
}

async function spawnBroker(
  name: string,
  wsPort: number,
  audience: string,
  tempDir: string,
  extraEnv: Record<string, string>
): Promise<{ proc: ChildProcess; logs: () => string }> {
  const dbPath = join(tempDir, `${name}-abuse.db`);
  let output = '';

  const env: Record<string, string | undefined> = {
    ...process.env,
    LOG_LEVEL: 'debug',
    MQTT_WS_PORT: String(wsPort),
    MQTT_TCP_PORT: String(wsPort + 1000),
    ENABLE_TCP_MQTT: 'false',
    MQTT_HOST: '127.0.0.1',
    AUTH_EXPECTED_AUDIENCE: audience,
    HTTP_REDIRECT_URL: '',
    MQTT_MAX_PACKET_BYTES: '65536',
    MQTT_SYS_INTERVAL_MS: '300',
    SUBSCRIBER_MAX_CONNECTIONS_DEFAULT: '5',
    SUBSCRIBER_1: 'admin:adminpass123:1:5',
    SUBSCRIBER_2: 'viewer:viewerpass123:2:5',
    SUBSCRIBER_3: 'limited:limitedpass123:3:5',
    ABUSE_ENFORCEMENT_ENABLED: 'false',
    ABUSE_DUPLICATE_WINDOW_SIZE: '100',
    ABUSE_DUPLICATE_WINDOW_MS: '300000',
    ABUSE_DUPLICATE_THRESHOLD: '10',
    ABUSE_MAX_DUPLICATES_PER_PACKET: '5',
    ABUSE_DUPLICATE_RATE_THRESHOLD: '0.3',
    ABUSE_DUPLICATE_RATE_WINDOW_MS: '300000',
    ABUSE_BUCKET_CAPACITY: '50',
    ABUSE_BUCKET_REFILL_RATE: '10',
    ABUSE_MAX_PACKET_SIZE: '255',
    ABUSE_MAX_TOPICS_PER_DAY: '3',
    ABUSE_ANOMALY_THRESHOLD: '10',
    ABUSE_MAX_IATA_CHANGES_24H: '3',
    ABUSE_TOPIC_HISTORY_SIZE: '50',
    ABUSE_TOPIC_HISTORY_WINDOW_MS: '86400000',
    ABUSE_PERSISTENCE_PATH: dbPath,
    ABUSE_PERSISTENCE_INTERVAL_MS: '300000',
    ABUSE_STATE_RETENTION_MS: '604800000',
    ...extraEnv,
  };

  const proc = spawn(process.execPath, ['dist/server.js'], {
    env: env as NodeJS.ProcessEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`Broker ${name} startup timed out: ${output}`)), 8000);
    proc.stdout?.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('Ready to accept connections')) {
        clearTimeout(timeout);
        resolve();
      }
    });
    proc.stderr?.on('data', (chunk) => {
      output += chunk.toString();
    });
    proc.on('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Broker ${name} exited prematurely with code ${code}: ${output}`));
    });
  });

  return { proc, logs: () => output };
}

async function waitForCondition(fn: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!fn() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 40));
  }
}

describe('Client Topics (CoreDrive): Unit Validation & Rate Limiter', () => {
  const pubkey = 'a1b2c3d4'.repeat(8);
  const otherPubkey = 'f0e1d2c3'.repeat(8);

  it('detects client topics case-insensitively and validates 64-hex pubkeys', () => {
    assert.strictEqual(isClientTopic(`meshcore/client/${pubkey}/packets`), true);
    assert.strictEqual(isClientTopic(`meshcore/CLIENT/${pubkey.toUpperCase()}/rf`), true);
    assert.strictEqual(isClientTopic(`meshcore/SEA/${pubkey.toUpperCase()}/packets`), false);
    assert.strictEqual(isClientTopic('other/client/abc/packets'), false);

    assert.strictEqual(isValidClientPubkey(pubkey), true);
    assert.strictEqual(isValidClientPubkey(pubkey.toUpperCase()), true);
    assert.strictEqual(isValidClientPubkey('a1b2'), false);
    assert.strictEqual(isValidClientPubkey('g'.repeat(64)), false);
  });

  it('parses CLIENT_ALLOWED_PUBKEYS into lowercased Set and skips invalid entries', () => {
    assert.strictEqual(parseAllowedClientPubkeys(undefined), null);
    assert.strictEqual(parseAllowedClientPubkeys('   '), null);
    const parsed = parseAllowedClientPubkeys(`${pubkey.toUpperCase()}, invalid, ${otherPubkey}`);
    assert.ok(parsed);
    assert.strictEqual(parsed.size, 2);
    assert.strictEqual(parsed.has(pubkey), true);
    assert.strictEqual(parsed.has(otherPubkey), true);
  });

  it('validates and normalizes all 5 allowed subtopics and enforces ACL/structure rules', () => {
    for (const sub of ALLOWED_CLIENT_SUBTOPICS) {
      const res = validateClientTopic(`meshcore/CLIENT/${pubkey.toUpperCase()}/${sub}`, pubkey);
      assert.strictEqual(res.valid, true, `Expected ${sub} to be valid`);
      assert.strictEqual(res.action, 'allow');
      assert.strictEqual(res.normalizedTopic, `meshcore/client/${pubkey}/${sub}`);
      assert.strictEqual(res.normalizedPubkey, pubkey);
      assert.strictEqual(res.subtopic, sub);
    }

    // Disconnect on cross-pubkey spoof, bad pubkey, extra segments, wildcards, NUL, whitespace
    assert.strictEqual(validateClientTopic(`meshcore/client/${otherPubkey}/packets`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/short/packets`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/packets/extra`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/+`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/#`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/packets\0`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/ ${pubkey}/packets`, pubkey).action, 'disconnect');

    // Silent drop on /internal and unknown subtopics under own pubkey
    const internalRes = validateClientTopic(`meshcore/client/${pubkey}/internal`, pubkey);
    assert.strictEqual(internalRes.valid, false);
    assert.strictEqual(internalRes.action, 'drop_silently');

    const unknownRes = validateClientTopic(`meshcore/client/${pubkey}/future_metric`, pubkey);
    assert.strictEqual(unknownRes.valid, false);
    assert.strictEqual(unknownRes.action, 'drop_silently');
  });

  it('validates per-subtopic JSON payloads and rejects malformed/spoofed payloads', () => {
    // 1. packets (with origin_id and without origin_id)
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({
          origin_id: pubkey,
          type: 'PACKET',
          direction: 'rx',
          raw: 'AABBCCDD',
          SNR: -7,
          RSSI: -92,
          gps: { lat: 51.05, lon: 3.72, acc_m: 8 },
        }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AABBCC', gps: { lat: 0, lon: 0 } }),
        pubkey
      ).valid,
      true
    );
    // Reject mismatched origin_id, bad raw hex, oversized raw, bad gps
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ origin_id: otherPubkey, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'ZZZZ', gps: { lat: 1, lon: 1 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AA'.repeat(256), gps: { lat: 1, lon: 1 } }),
        pubkey,
        255
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'AABB', gps: { lat: 95, lon: 1 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'AABB' }), pubkey).valid,
      false
    );

    // 2. rf
    assert.strictEqual(
      validateClientPayload(
        'rf',
        JSON.stringify({ uptime_secs: 84213, gps: { lat: 51.2, lon: 4.4, acc_m: 8 } }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('rf', JSON.stringify({ gps: { lat: 51.2, lon: 4.4 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('rf', JSON.stringify({ uptime_secs: -1, gps: { lat: 51.2, lon: 4.4 } }), pubkey).valid,
      false
    );

    // 3. regions (empty array allowed, optional gps)
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: otherPubkey, regions: [] }), pubkey).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: 'short', regions: ['us'] }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: otherPubkey, regions: 'not-array' }), pubkey).valid,
      false
    );

    // 4. names (NUL padding trimmed before 31-rune check, control chars rejected)
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'Repeater-1\0\0' }), pubkey).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'x'.repeat(32) }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'bad\nname' }), pubkey).valid,
      false
    );

    // 5. uplink
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({ tag: 'cd-123', channel: '#coredrive', echoes: [] }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('uplink', JSON.stringify({ tag: '', channel: '#coredrive' }), pubkey).valid,
      false
    );

    // Non-object JSON rejected
    assert.strictEqual(validateClientPayload('packets', '[]', pubkey).valid, false);
    assert.strictEqual(validateClientPayload('packets', '{bad json', pubkey).valid, false);
  });

  it('enforces burst-tolerant per-pubkey and per-IP rate limits with bounded memory', () => {
    const limiter = new ClientRateLimiter(5, 2, 10, 0, 60_000);
    try {
      const t0 = 1_000_000;
      for (let i = 0; i < 5; i++) {
        assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0), true);
      }
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0), false);

      // Refill 1 second -> +2 tokens
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), true);
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), true);
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), false);

      // Per-IP cap (3x burst = 15): rotating pubkeys from same IP still hits IP cap
      const t1 = 2_000_000;
      for (let i = 0; i < 15; i++) {
        const k = i.toString(16).padStart(64, '0');
        assert.strictEqual(limiter.consume(k, '198.51.100.77', t1), true);
      }
      assert.strictEqual(limiter.consume('f'.repeat(64), '198.51.100.77', t1), false);
      assert.ok(limiter.getStats().trackedPubkeys <= 10);
    } finally {
      limiter.destroy();
    }
  });

  it('keeps peer-bridge client topic forwarding opt-in', () => {
    const topic = `meshcore/client/${pubkey}/packets`;
    const payload = JSON.stringify({ origin_id: pubkey, raw: 'AABB', gps: { lat: 1, lon: 2 } });

    assert.strictEqual(isForwardableTopic(topic), false);
    assert.strictEqual(isForwardableTopic(topic, true), true);
    assert.strictEqual(validatePeerPacket(topic, payload).valid, false);
    const allowed = validatePeerPacket(topic, payload, () => true, { allowClientTopics: true });
    assert.strictEqual(allowed.valid, true);
    assert.strictEqual(allowed.isClientTopic, true);
    assert.strictEqual(allowed.normalizedTopic, topic);
  });
});

describe('Client Topics (CoreDrive): End-to-End Compiled Broker Tests', () => {
  it('fails closed when ENABLE_CLIENT_TOPICS=false (Role 5 login refused, JWT client publish rejected)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-disabled-'));
    const port = await getFreePort();
    const clientKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerKey = clientKey.publicKeyHex.toLowerCase();
    const { proc } = await spawnBroker('disabled', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'false',
      SUBSCRIBER_4: 'coredrive:cdpass123:5:10',
    });

    try {
      // Role 5 refused
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, lowerKey, 'coredrive', 'cdpass123'),
        /CONNACK refused/
      );

      // JWT client publish to meshcore/client/* rejected & closed
      const jwt = await createPeerJwt(clientKey, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `jwt_${lowerKey.slice(0, 8)}`,
        `v1_${clientKey.publicKeyHex}`,
        jwt
      );
      await jwtClient.publish(
        `meshcore/client/${lowerKey}/packets`,
        JSON.stringify({ origin_id: lowerKey, raw: 'AABB', gps: { lat: 1, lon: 2 } }),
        { qos: 0 }
      );
      await jwtClient.waitForClose(3000);
    } finally {
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('supports Ed25519 JWT and Role 5 CoreDrive publishing, enforces ACLs, privacy filtering, schema drops, and $SYS metrics', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-e2e-'));
    const port = await getFreePort();
    const jwtDriver = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const role5Pubkey = 'b4'.repeat(32);
    const otherPubkey = 'c5'.repeat(32);

    const { proc } = await spawnBroker('client-e2e', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
      SUBSCRIBER_4: 'coredrive:cdpass123:5:10',
      CLIENT_RATE_LIMIT_BURST: '20',
      CLIENT_RATE_LIMIT_PER_SEC: '5',
      CLIENT_MAX_CONNECTIONS_PER_IP: '10',
    });

    const clients: MqttWsClient[] = [];
    try {
      const adminSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_admin', 'admin', 'adminpass123');
      const fullSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_full', 'viewer', 'viewerpass123');
      const limitedSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_lim', 'limited', 'limitedpass123');
      clients.push(adminSub, fullSub, limitedSub);

      await adminSub.subscribe('#');
      await fullSub.subscribe('meshcore/#');
      await limitedSub.subscribe('meshcore/#');

      // 1. Non-64-hex clientId rejected for Role 5
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'not-a-pubkey', 'coredrive', 'cdpass123'),
        /CONNACK refused/
      );

      // 2. Role 5 connects with 64-hex clientId and publishes all 5 subtopics with QoS 1 + retain=true (must be stripped)
      const role5Client = await connectMqttWsClient(`ws://127.0.0.1:${port}`, role5Pubkey, 'coredrive', 'cdpass123');
      clients.push(role5Client);

      const payloads: Array<[string, Record<string, any>]> = [
        ['packets', { origin_id: role5Pubkey, raw: 'AABBCCDD', SNR: -5, RSSI: -90, gps: { lat: 32.77, lon: -96.79, acc_m: 5 } }],
        ['rf', { origin_id: role5Pubkey, uptime_secs: 100, noise_floor: -115, gps: { lat: 32.77, lon: -96.79 } }],
        ['regions', { origin_id: role5Pubkey, target: otherPubkey, regions: ['us-tx', '*'] }],
        ['names', { origin_id: role5Pubkey, target: otherPubkey, name: 'DFW-Repeater-1' }],
        ['uplink', { origin_id: role5Pubkey, tag: 'cd-test-1', channel: '#coredrive', echoes: [] }],
      ];

      for (const [sub, body] of payloads) {
        await role5Client.publish(`meshcore/CLIENT/${role5Pubkey.toUpperCase()}/${sub}`, JSON.stringify(body), {
          qos: 1,
          retain: true,
        });
      }

      // 3. Unknown subtopic and invalid JSON payload are silently dropped (QoS 1 PUBACK received, socket stays open)
      await role5Client.publish(
        `meshcore/client/${role5Pubkey}/unknown_subtopic`,
        JSON.stringify({ origin_id: role5Pubkey }),
        { qos: 1 }
      );
      await role5Client.publish(
        `meshcore/client/${role5Pubkey}/packets`,
        JSON.stringify({ origin_id: role5Pubkey, raw: 'AABB' }), // missing gps
        { qos: 1 }
      );
      // Verify connection is still alive after silent drops
      await role5Client.publish(
        `meshcore/client/${role5Pubkey}/uplink`,
        JSON.stringify({ origin_id: role5Pubkey, tag: 'still-alive', channel: '#coredrive' }),
        { qos: 1 }
      );

      // 4. Ed25519 JWT client publishes both client/* and normal observer SEA/packets
      const jwt = await createPeerJwt(jwtDriver, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `obs_${jwtDriver.publicKeyHex.slice(0, 8)}`,
        `v1_${jwtDriver.publicKeyHex}`,
        jwt
      );
      clients.push(jwtClient);

      const lowerJwtKey = jwtDriver.publicKeyHex.toLowerCase();
      await jwtClient.publish(
        `meshcore/CLIENT/${jwtDriver.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: jwtDriver.publicKeyHex, raw: '11223344', gps: { lat: 30.26, lon: -97.74 } }),
        { qos: 1 }
      );
      await jwtClient.publish(
        `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: jwtDriver.publicKeyHex, raw: '55667788', SNR: 6, RSSI: -80 }),
        { qos: 1 }
      );

      await waitForCondition(() =>
        fullSub.received.filter((m) => m.topic.startsWith('meshcore/client/')).length >= 7 &&
        limitedSub.received.some((m) => m.topic === `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`)
      );

      // Verify Role 2 received all 7 valid client messages, normalized lowercase, with retain stripped
      const fullClientMsgs = fullSub.received.filter((m) => m.topic.startsWith('meshcore/client/'));
      assert.strictEqual(fullClientMsgs.length, 7);
      assert.ok(fullClientMsgs.every((m) => m.retain === false));
      assert.ok(fullClientMsgs.some((m) => m.topic === `meshcore/client/${lowerJwtKey}/packets`));
      assert.ok(!fullClientMsgs.some((m) => m.topic.includes('unknown_subtopic')));

      // Verify Role 3 (LIMITED) did NOT receive any meshcore/client/* messages (GPS privacy),
      // while still receiving observer SEA/packets with SNR/RSSI stripped
      const limClientMsgs = limitedSub.received.filter((m) => m.topic.startsWith('meshcore/client/'));
      assert.strictEqual(limClientMsgs.length, 0);
      const limObs = limitedSub.received.find((m) => m.topic === `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`);
      assert.ok(limObs);
      const parsedLimObs = JSON.parse(limObs.payload);
      assert.strictEqual(parsedLimObs.SNR, undefined);

      // Late Role 1 subscriber must NOT receive any retained meshcore/client/* message
      const lateAdmin = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'late_admin', 'admin', 'adminpass123');
      clients.push(lateAdmin);
      await lateAdmin.subscribe('meshcore/client/#');
      await new Promise((r) => setTimeout(r, 150));
      assert.strictEqual(lateAdmin.received.length, 0, 'Client messages must never be retained');

      // Check $SYS telemetry: client_publishers >= 1, client_* subtopic counts, and NO "client" region
      await waitForCondition(() =>
        adminSub.received.some((m) => m.topic === '$SYS/broker/traffic/by_subtopic/client_uplink' && Number(m.payload) >= 2) &&
        adminSub.received.some((m) => m.topic === '$SYS/broker/clients/client_publishers' && Number(m.payload) >= 1) &&
        adminSub.received.some((m) => m.topic === '$SYS/broker/regions')
      );
      const latestRegions = [...adminSub.received].reverse().find((m) => m.topic === '$SYS/broker/regions');
      assert.ok(latestRegions);
      const parsedRegions = JSON.parse(latestRegions.payload);
      assert.strictEqual(parsedRegions.regions.client, undefined);
      assert.strictEqual(parsedRegions.regions.CLIENT, undefined);

      // 5. Role 5 ACL violations disconnect the client:
      // 5a. Cross-pubkey publish
      await role5Client.publish(
        `meshcore/client/${otherPubkey}/packets`,
        JSON.stringify({ origin_id: otherPubkey, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        { qos: 0 }
      );
      await role5Client.waitForClose(3000);

      // 5b. Publishing to observer IATA topic
      const role5ClientB = await connectMqttWsClient(`ws://127.0.0.1:${port}`, role5Pubkey, 'coredrive', 'cdpass123');
      clients.push(role5ClientB);
      await role5ClientB.publish(
        `meshcore/SEA/${role5Pubkey.toUpperCase()}/packets`,
        JSON.stringify({ origin_id: role5Pubkey, raw: 'AABB' }),
        { qos: 0 }
      );
      await role5ClientB.waitForClose(3000);

      // 5c. Attempting to subscribe
      const role5ClientC = await connectMqttWsClient(`ws://127.0.0.1:${port}`, role5Pubkey, 'coredrive', 'cdpass123');
      clients.push(role5ClientC);
      role5ClientC.subscribe('meshcore/#').catch(() => {});
      await role5ClientC.waitForClose(3000);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces CLIENT_ALLOWED_PUBKEYS, per-IP connection caps, and clean same-clientId reconnect replacement', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-limits-'));
    const port = await getFreePort();
    const allowedA = '11'.repeat(32);
    const allowedB = '22'.repeat(32);
    const deniedC = '33'.repeat(32);
    const deniedJwtKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const { proc } = await spawnBroker('limits', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
      SUBSCRIBER_4: 'coredrive:cdpass123:5:2',
      CLIENT_ALLOWED_PUBKEYS: `${allowedA},${allowedB}`,
      CLIENT_MAX_CONNECTIONS_PER_IP: '1',
    });

    const clients: MqttWsClient[] = [];
    try {
      // Unapproved pubkey rejected for Role 5
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, deniedC, 'coredrive', 'cdpass123'),
        /CONNACK refused/
      );

      // Unapproved pubkey rejected for JWT client publish
      const deniedJwt = await createPeerJwt(deniedJwtKey, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        'jwt_unapproved',
        `v1_${deniedJwtKey.publicKeyHex}`,
        deniedJwt
      );
      clients.push(jwtClient);
      await jwtClient.publish(
        `meshcore/client/${deniedJwtKey.publicKeyHex.toLowerCase()}/packets`,
        JSON.stringify({ origin_id: deniedJwtKey.publicKeyHex, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        { qos: 0 }
      );
      await jwtClient.waitForClose(3000);

      // Connect allowedA (hits per-IP cap=1)
      const c1 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, allowedA, 'coredrive', 'cdpass123');
      clients.push(c1);

      // Different pubkey from same IP is blocked by CLIENT_MAX_CONNECTIONS_PER_IP=1
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, allowedB, 'coredrive', 'cdpass123'),
        /CONNACK refused/
      );

      // Reconnecting with the SAME clientId (allowedA) cleanly replaces c1 even with cap=1
      const c1Reconnect = await connectMqttWsClient(`ws://127.0.0.1:${port}`, allowedA, 'coredrive', 'cdpass123');
      clients.push(c1Reconnect);
      await c1.waitForClose(3000);

      await c1Reconnect.publish(
        `meshcore/client/${allowedA}/uplink`,
        JSON.stringify({ origin_id: allowedA, tag: 'reconnected', channel: '#coredrive' }),
        { qos: 1 }
      );

      // Disconnecting c1Reconnect frees the per-IP slot so allowedB can now connect
      c1Reconnect.close();
      await c1Reconnect.waitForClose(3000);
      const c2 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, allowedB, 'coredrive', 'cdpass123');
      clients.push(c2);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('keeps peer forwarding opt-in (blocked when PEER_FORWARD_CLIENT_TOPICS=false, forwarded when true)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-peer-'));
    const portA1 = await getFreePort();
    const portB1 = await getFreePort();
    const portA2 = await getFreePort();
    const portB2 = await getFreePort();

    const peerKeyA = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const peerKeyB = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const role5Key = 'd6'.repeat(32);

    const procs: ChildProcess[] = [];
    const clients: MqttWsClient[] = [];

    try {
      // Scenario 1: PEER_FORWARD_CLIENT_TOPICS=false (default) -> client topics stay local
      const b1 = await spawnBroker('B1', portB1, 'b1.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a1 = await spawnBroker('A1', portA1, 'a1.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        SUBSCRIBER_4: 'coredrive:cdpass123:5:10',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB1}|b1.local`,
      });
      procs.push(b1.proc, a1.proc);

      const subB1 = await connectMqttWsClient(`ws://127.0.0.1:${portB1}`, 'sub_b1', 'viewer', 'viewerpass123');
      const cdA1 = await connectMqttWsClient(`ws://127.0.0.1:${portA1}`, role5Key, 'coredrive', 'cdpass123');
      clients.push(subB1, cdA1);
      await subB1.subscribe('meshcore/#');
      await waitForCondition(() => a1.logs().includes('Connected to peer'));

      await cdA1.publish(
        `meshcore/client/${role5Key}/packets`,
        JSON.stringify({ origin_id: role5Key, raw: 'AABBCC', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );
      await new Promise((r) => setTimeout(r, 250));
      assert.strictEqual(
        subB1.received.filter((m) => m.topic.startsWith('meshcore/client/')).length,
        0,
        'Client topics must not forward to peers when PEER_FORWARD_CLIENT_TOPICS=false'
      );

      // Scenario 2: PEER_FORWARD_CLIENT_TOPICS=true on both brokers -> client topics forward & validate
      const b2 = await spawnBroker('B2', portB2, 'b2.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a2 = await spawnBroker('A2', portA2, 'a2.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        SUBSCRIBER_4: 'coredrive:cdpass123:5:10',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB2}|b2.local`,
      });
      procs.push(b2.proc, a2.proc);

      const subB2 = await connectMqttWsClient(`ws://127.0.0.1:${portB2}`, 'sub_b2', 'viewer', 'viewerpass123');
      const cdA2 = await connectMqttWsClient(`ws://127.0.0.1:${portA2}`, role5Key, 'coredrive', 'cdpass123');
      clients.push(subB2, cdA2);
      await subB2.subscribe('meshcore/#');
      await waitForCondition(() => a2.logs().includes('Connected to peer'));

      await cdA2.publish(
        `meshcore/client/${role5Key}/packets`,
        JSON.stringify({ origin_id: role5Key, raw: 'AABBCCDD', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );
      await waitForCondition(() =>
        subB2.received.some((m) => m.topic === `meshcore/client/${role5Key}/packets`)
      );
      assert.strictEqual(
        subB2.received.filter((m) => m.topic === `meshcore/client/${role5Key}/packets`).length,
        1
      );
    } finally {
      for (const c of clients) c.close();
      for (const p of procs) {
        p.kill();
        await new Promise((r) => p.once('exit', r));
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
