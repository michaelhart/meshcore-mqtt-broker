import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { WebSocket } from 'ws';
import { hashPassword } from '../src/subscribers.js';

const dir = mkdtempSync(join(tmpdir(), 'broker-int-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubHex = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex').toUpperCase();
  const makeToken = (claims: Record<string, unknown> = {}) => {
    const now = Math.floor(Date.now() / 1000);
    const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const signed = `${part({ alg: 'Ed25519', typ: 'JWT' })}.${part({
      publicKey: pubHex,
      aud: 'test.broker',
      iat: now,
      exp: now + 3600,
      ...claims,
    })}`;
    return `${signed}.${sign(null, Buffer.from(signed), privateKey).toString('hex')}`;
  };
  return { pubHex, makeToken };
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('unexpected address')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

// --- Minimal MQTT 3.1.1 wire helpers ---

function encodeVarInt(len: number): Buffer {
  const out: number[] = [];
  do {
    let byte = len % 128;
    len = Math.floor(len / 128);
    if (len > 0) byte |= 0x80;
    out.push(byte);
  } while (len > 0);
  return Buffer.from(out);
}

function mqttStr(text: string): Buffer {
  const b = Buffer.from(text, 'utf8');
  const len = Buffer.alloc(2);
  len.writeUInt16BE(b.length);
  return Buffer.concat([len, b]);
}

function buildPacket(headerByte: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([headerByte]), encodeVarInt(body.length), body]);
}

function mqttConnect(clientId: string, username: string, password: string): Buffer {
  const variable = Buffer.concat([
    mqttStr('MQTT'),
    Buffer.from([4, 0xc2, 0, 60]), // MQTT 3.1.1, clean=1, username=1, password=1, keepalive=60
  ]);
  const payload = Buffer.concat([mqttStr(clientId), mqttStr(username), mqttStr(password)]);
  return buildPacket(0x10, Buffer.concat([variable, payload]));
}

function mqttSubscribe(packetId: number, topics: string[]): Buffer {
  const idBuf = Buffer.alloc(2);
  idBuf.writeUInt16BE(packetId);
  const items = topics.map(t => Buffer.concat([mqttStr(t), Buffer.from([0])]));
  return buildPacket(0x82, Buffer.concat([idBuf, ...items]));
}

function mqttUnsubscribe(packetId: number, topics: string[]): Buffer {
  const idBuf = Buffer.alloc(2);
  idBuf.writeUInt16BE(packetId);
  const items = topics.map(t => mqttStr(t));
  return buildPacket(0xa2, Buffer.concat([idBuf, ...items]));
}

function mqttPublish(topic: string, payload: Buffer | string, qos: 0 | 1 | 2 = 0, packetId = 1): Buffer {
  const payloadBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8');
  const headerByte = 0x30 | (qos << 1);
  const parts = [mqttStr(topic)];
  if (qos > 0) {
    const idBuf = Buffer.alloc(2);
    idBuf.writeUInt16BE(packetId);
    parts.push(idBuf);
  }
  parts.push(payloadBuf);
  return buildPacket(headerByte, Buffer.concat(parts));
}

interface ParsedPacket {
  type: number;
  flags: number;
  body: Buffer;
}

function parsePackets(buf: Buffer): { packets: ParsedPacket[]; rest: Buffer } {
  const packets: ParsedPacket[] = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const header = buf[offset];
    let mult = 1;
    let len = 0;
    let pos = offset + 1;
    let done = false;
    while (pos < buf.length) {
      const byte = buf[pos++];
      len += (byte & 0x7f) * mult;
      mult *= 128;
      if ((byte & 0x80) === 0) {
        done = true;
        break;
      }
    }
    if (!done || pos + len > buf.length) break;
    packets.push({ type: header >> 4, flags: header & 0x0f, body: buf.subarray(pos, pos + len) });
    offset = pos + len;
  }
  return { packets, rest: buf.subarray(offset) };
}

function decodePublish(pkt: ParsedPacket): { topic: string; payload: string } {
  const qos = (pkt.flags >> 1) & 0x03;
  const topicLen = pkt.body.readUInt16BE(0);
  const topic = pkt.body.subarray(2, 2 + topicLen).toString('utf8');
  const payloadStart = 2 + topicLen + (qos > 0 ? 2 : 0);
  return { topic, payload: pkt.body.subarray(payloadStart).toString('utf8') };
}

class TestMqttClient {
  private buf = Buffer.alloc(0);
  private waiters: Array<(pkt: ParsedPacket) => boolean> = [];
  private inbox: ParsedPacket[] = [];
  closed = false;
  private closeResolve!: () => void;
  readonly onClose: Promise<void>;

  constructor(private readonly ws: WebSocket) {
    this.onClose = new Promise(resolve => { this.closeResolve = resolve; });
    ws.on('message', (data: Buffer) => {
      this.buf = Buffer.concat([this.buf, Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer)]);
      const { packets, rest } = parsePackets(this.buf);
      this.buf = Buffer.from(rest);
      for (const pkt of packets) {
        const idx = this.waiters.findIndex(fn => fn(pkt));
        if (idx >= 0) this.waiters.splice(idx, 1);
        else this.inbox.push(pkt);
      }
    });
    ws.on('close', () => {
      this.closed = true;
      this.closeResolve();
    });
  }

  static async connect(
    port: number,
    clientId: string,
    username: string,
    password: string,
    headers: Record<string, string> = {},
  ): Promise<{ client: TestMqttClient; connack: number }> {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });
    const client = new TestMqttClient(ws);
    ws.send(mqttConnect(clientId, username, password));
    const pkt = await client.nextPacket(p => p.type === 2, 3000);
    return { client, connack: pkt.body[1] };
  }

  send(data: Buffer): void {
    this.ws.send(data);
  }

  nextPacket(predicate: (pkt: ParsedPacket) => boolean, timeoutMs = 2000): Promise<ParsedPacket> {
    const existing = this.inbox.findIndex(predicate);
    if (existing >= 0) {
      return Promise.resolve(this.inbox.splice(existing, 1)[0]);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(handler);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error('Timed out waiting for MQTT packet'));
      }, timeoutMs);
      const handler = (pkt: ParsedPacket) => {
        if (!predicate(pkt)) return false;
        clearTimeout(timer);
        resolve(pkt);
        return true;
      };
      this.waiters.push(handler);
    });
  }

  async subscribe(topics: string[], packetId = 1): Promise<number[]> {
    this.send(mqttSubscribe(packetId, topics));
    const suback = await this.nextPacket(p => p.type === 9, 2000);
    return [...suback.body.subarray(2)];
  }

  async unsubscribe(topics: string[], packetId = 1): Promise<void> {
    this.send(mqttUnsubscribe(packetId, topics));
    await this.nextPacket(p => p.type === 11, 2000);
  }

  async nextPublish(predicate: (msg: { topic: string; payload: string }) => boolean, timeoutMs = 2000) {
    const pkt = await this.nextPacket(p => p.type === 3 && predicate(decodePublish(p)), timeoutMs);
    return decodePublish(pkt);
  }

  /** Every message received so far that nothing waited for */
  takePublishes(): { topic: string; payload: string }[] {
    const publishes = this.inbox.filter(p => p.type === 3).map(decodePublish);
    this.inbox = this.inbox.filter(p => p.type !== 3);
    return publishes;
  }

  close(): void {
    this.ws.terminate();
  }
}

let brokerIndex = 0;
async function startBroker(envOverrides: Record<string, string> = {}): Promise<{ port: number; proc: ChildProcess; logs: string[]; stop: () => Promise<void> }> {
  const port = await getFreePort();
  const id = ++brokerIndex;
  const logs: string[] = [];
  const proc = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      MQTT_WS_PORT: String(port),
      MQTT_HOST: '127.0.0.1',
      AUTH_EXPECTED_AUDIENCE: 'test.broker',
      SUBSCRIBER_MAX_CONNECTIONS_DEFAULT: '5',
      SUBSCRIBER_1: 'admin:secret:1:5',
      ABUSE_ENFORCEMENT_ENABLED: 'false',
      ABUSE_DUPLICATE_WINDOW_SIZE: '100',
      ABUSE_DUPLICATE_WINDOW_MS: '300000',
      ABUSE_DUPLICATE_THRESHOLD: '10',
      ABUSE_BUCKET_CAPACITY: '20',
      ABUSE_BUCKET_REFILL_RATE: '3',
      ABUSE_MAX_PACKET_SIZE: '255',
      ABUSE_MAX_TOPICS_PER_DAY: '3',
      ABUSE_ANOMALY_THRESHOLD: '10',
      ABUSE_MAX_IATA_CHANGES_24H: '3',
      ABUSE_TOPIC_HISTORY_SIZE: '50',
      ABUSE_TOPIC_HISTORY_WINDOW_MS: '86400000',
      ABUSE_PERSISTENCE_PATH: join(dir, `broker-${id}.db`),
      ABUSE_PERSISTENCE_INTERVAL_MS: '300000',
      BLOCKLIST_PATH: join(dir, `blocklist-${id}.txt`),
      BLOCKLIST_HITS_PATH: join(dir, `hits-${id}.jsonl`),
      SUBSCRIBERS_PATH: join(dir, `subscribers-${id}.json`),
      ...envOverrides,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Broker failed to start:\n${logs.join('')}`)), 10_000);
    const onData = (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      logs.push(text);
      if (text.includes('Ready to accept connections')) {
        clearTimeout(timer);
        resolve();
      }
    };
    proc.stdout?.on('data', onData);
    proc.stderr?.on('data', onData);
    proc.once('exit', code => {
      clearTimeout(timer);
      reject(new Error(`Broker exited early with ${code}:\n${logs.join('')}`));
    });
  });

  const stop = () => new Promise<void>(resolve => {
    if (proc.exitCode !== null) return resolve();
    proc.once('exit', () => resolve());
    proc.kill('SIGTERM');
    setTimeout(() => { proc.kill('SIGKILL'); resolve(); }, 3000).unref();
  });

  return { port, proc, logs, stop };
}

describe('Broker end-to-end limits and authorization', () => {
  it('enforces topic/subscribe caps, payload size, QoS 2, connection cap per key, bounded /internal claims, and new-key check before verify', async () => {
    const broker = await startBroker({
      PUBLISH_MAX_BYTES: '512',
      MAX_CONNECTIONS_PER_KEY: '3',
      NEW_KEYS_PER_IP_PER_HOUR: '2',
    });
    const openClients: TestMqttClient[] = [];
    try {
      const { client: admin, connack: adminAck } = await TestMqttClient.connect(broker.port, 'ingestor', 'admin', 'secret', { 'cf-connecting-ip': '198.51.100.1' });
      openClients.push(admin);
      assert.equal(adminAck, 0);
      const granted = await admin.subscribe([
        'meshcore/+/+/packets',
        'meshcore/+/+/status',
        'meshcore/+/+/raw',
        'meshcore/+/+/internal',
        'meshcore/+/+/serial/responses',
      ]);
      assert.deepEqual(granted, [0, 0, 0, 0, 0]);

      // Publisher with valid JWT + extra claims + long client string -> allowed; /internal has allowlisted bounded claims only
      const k1 = makeKeypair();
      const { client: pub1, connack: pub1Ack } = await TestMqttClient.connect(
        broker.port,
        'obs-1',
        `v1_${k1.pubHex}`,
        k1.makeToken({
          owner: 'owner-id',
          email: 'obs@example.com',
          client: 'c'.repeat(300),
          extraClaim: 'dropped',
        }),
        { 'cf-connecting-ip': '203.0.113.10' },
      );
      openClients.push(pub1);
      assert.equal(pub1Ack, 0);

      const pktPayload = JSON.stringify({ origin_id: k1.pubHex, raw: '01020304' });
      pub1.send(mqttPublish(`meshcore/SEA/${k1.pubHex}/packets`, pktPayload, 0));

      const deliveredPkt = await admin.nextPublish(m => m.topic === `meshcore/SEA/${k1.pubHex}/packets`);
      assert.equal(deliveredPkt.payload, pktPayload);

      const internalMsg = await admin.nextPublish(m => m.topic === `meshcore/SEA/${k1.pubHex}/internal`);
      const internalBody = JSON.parse(internalMsg.payload);
      assert.deepEqual(Object.keys(internalBody.jwt_payload).sort(), ['aud', 'client', 'email', 'exp', 'iat', 'owner', 'publicKey']);
      assert.equal(internalBody.jwt_payload.client.length, 200);
      assert.equal(internalBody.jwt_payload.extraClaim, undefined);

      // Publisher raw and serial/responses allowed
      const rawPayload = JSON.stringify({ origin_id: k1.pubHex, raw: 'aabbcc' });
      pub1.send(mqttPublish(`meshcore/SEA/${k1.pubHex}/raw`, rawPayload, 0));
      const deliveredRaw = await admin.nextPublish(m => m.topic === `meshcore/SEA/${k1.pubHex}/raw`);
      assert.equal(deliveredRaw.payload, rawPayload);

      pub1.send(mqttPublish(`meshcore/SEA/${k1.pubHex}/serial/responses`, 'aaa.bbb.ccc', 0));
      const serialResp = await admin.nextPublish(m => m.topic === `meshcore/SEA/${k1.pubHex}/serial/responses`);
      assert.equal(serialResp.payload, 'aaa.bbb.ccc');

      // Publisher subscribe: '+' allowed in segment 1, up to 4 valid serial/commands filters allowed, 5th closes session
      assert.deepEqual(await pub1.subscribe([`meshcore/+/${k1.pubHex}/serial/commands`], 10), [0]);
      assert.deepEqual(await pub1.subscribe([`meshcore/PDX/${k1.pubHex}/serial/commands`], 11), [0]);
      assert.deepEqual(await pub1.subscribe([`meshcore/BOS/${k1.pubHex}/serial/commands`], 12), [0]);
      assert.deepEqual(await pub1.subscribe([`meshcore/test/${k1.pubHex}/serial/commands`], 13), [0]);
      // 5th distinct subscription is denied (broker closes session)
      pub1.send(mqttSubscribe(14, [`meshcore/LAX/${k1.pubHex}/serial/commands`]));
      await new Promise(resolve => setTimeout(resolve, 150));
      assert.ok(broker.logs.join('').includes('Publisher subscription limit exceeded'));

      // Concurrent connections per key: 4th distinct clientId is accepted and evicts the oldest (c1),
      // and eviction logging is throttled to once per key per 10 minutes
      const k2 = makeKeypair();
      const token2 = k2.makeToken();
      const p2a = await TestMqttClient.connect(broker.port, 'c1', `v1_${k2.pubHex}`, token2, { 'cf-connecting-ip': '203.0.113.20' });
      const p2b = await TestMqttClient.connect(broker.port, 'c2', `v1_${k2.pubHex}`, token2, { 'cf-connecting-ip': '203.0.113.20' });
      const p2c = await TestMqttClient.connect(broker.port, 'c3', `v1_${k2.pubHex}`, token2, { 'cf-connecting-ip': '203.0.113.20' });
      openClients.push(p2a.client, p2b.client, p2c.client);
      assert.equal(p2a.connack, 0);
      assert.equal(p2b.connack, 0);
      assert.equal(p2c.connack, 0);

      // 4th distinct clientId succeeds and closes oldest (p2a)
      const p2d = await TestMqttClient.connect(broker.port, 'c4', `v1_${k2.pubHex}`, token2, { 'cf-connecting-ip': '203.0.113.20' });
      openClients.push(p2d.client);
      assert.equal(p2d.connack, 0);
      await p2a.client.onClose;
      assert.equal(p2a.client.closed, true);
      assert.equal(p2b.client.closed, false);
      assert.equal(p2c.client.closed, false);

      // 5th distinct clientId succeeds and closes next oldest (p2b); eviction logged only once in 10 min
      const p2e = await TestMqttClient.connect(broker.port, 'c5', `v1_${k2.pubHex}`, token2, { 'cf-connecting-ip': '203.0.113.20' });
      openClients.push(p2e.client);
      assert.equal(p2e.connack, 0);
      await p2b.client.onClose;
      assert.equal(p2b.client.closed, true);
      const evictionLogs = broker.logs.join('').split('\n').filter(l => l.includes('Closed 1 oldest connection'));
      assert.equal(evictionLogs.length, 1);

      // Oversized payload (>512 bytes) and disallowed subtopic (/x/internal) are refused; QoS 2 is accepted (some observers publish with it)
      p2c.client.send(mqttPublish(`meshcore/SEA/${k2.pubHex}/packets`, JSON.stringify({ origin_id: k2.pubHex, pad: 'x'.repeat(600) }), 0));
      p2d.client.send(mqttPublish(`meshcore/SEA/${k2.pubHex}/packets`, JSON.stringify({ origin_id: k2.pubHex }), 2, 77));
      p2e.client.send(mqttPublish(`meshcore/SEA/${k2.pubHex}/x/internal`, JSON.stringify({ origin_id: k2.pubHex }), 0));
      await new Promise(resolve => setTimeout(resolve, 150));
      const allLogs = broker.logs.join('');
      assert.ok(allLogs.includes('Payload too large'));
      assert.ok(!allLogs.includes('QoS 2 is not supported'));
      assert.ok(allLogs.includes('Publishers cannot publish to x/internal'));

      // New-key limiter runs before Ed25519 verification:
      // IP 203.0.113.30 logs in with 2 valid keys (hitting NEW_KEYS_PER_IP_PER_HOUR=2), then 3rd key with a bogus token
      // is refused by NEW_KEYS_PER_IP_PER_HOUR rather than invalid signature
      const nk1 = makeKeypair();
      const nk2 = makeKeypair();
      const nk3 = makeKeypair();
      const r1 = await TestMqttClient.connect(broker.port, 'nk1', `v1_${nk1.pubHex}`, nk1.makeToken(), { 'cf-connecting-ip': '203.0.113.30' });
      const r2 = await TestMqttClient.connect(broker.port, 'nk2', `v1_${nk2.pubHex}`, nk2.makeToken(), { 'cf-connecting-ip': '203.0.113.30' });
      openClients.push(r1.client, r2.client);
      assert.equal(r1.connack, 0);
      assert.equal(r2.connack, 0);
      const r3 = await TestMqttClient.connect(broker.port, 'nk3', `v1_${nk3.pubHex}`, 'not.a.jwt', { 'cf-connecting-ip': '203.0.113.30' });
      openClients.push(r3.client);
      assert.equal(r3.connack, 5);
      await new Promise(resolve => setTimeout(resolve, 50));
      assert.ok(broker.logs.join('').includes(`New public key ${nk3.pubHex.substring(0, 8)} refused`));
    } finally {
      for (const c of openClients) c.close();
      await broker.stop();
    }
  });

  it('silences abusive packets ONLY when ABUSE_ENFORCEMENT_ENABLED=true', async () => {
    for (const enforced of [false, true]) {
      const broker = await startBroker({
        ABUSE_ENFORCEMENT_ENABLED: String(enforced),
        ABUSE_BUCKET_CAPACITY: '2',
        ABUSE_BUCKET_REFILL_RATE: '0.0001',
      });
      const openClients: TestMqttClient[] = [];
      try {
        const { client: admin } = await TestMqttClient.connect(broker.port, 'ingestor', 'admin', 'secret', { 'cf-connecting-ip': '198.51.100.1' });
        openClients.push(admin);
        await admin.subscribe(['meshcore/+/+/packets', 'meshcore/+/+/internal']);

        const k = makeKeypair();
        const { client: pub } = await TestMqttClient.connect(broker.port, 'pub', `v1_${k.pubHex}`, k.makeToken(), { 'cf-connecting-ip': '203.0.113.40' });
        openClients.push(pub);

        const received: number[] = [];
        const targetTopic = `meshcore/SEA/${k.pubHex}/packets`;
        for (let seq = 1; seq <= 4; seq++) {
          pub.send(mqttPublish(targetTopic, JSON.stringify({ origin_id: k.pubHex, seq }), 0));
        }

        // Collect packets for 300ms
        const deadline = Date.now() + 300;
        while (Date.now() < deadline) {
          try {
            const msg = await admin.nextPublish(m => m.topic === targetTopic, Math.max(20, deadline - Date.now()));
            received.push(JSON.parse(msg.payload).seq);
          } catch {
            break;
          }
        }

        if (enforced) {
          assert.deepEqual(received, [1, 2], 'packets 3 and 4 should be silenced when enforcement is enabled');
        } else {
          assert.deepEqual(received, [1, 2, 3, 4], 'all packets must pass when enforcement is disabled');
        }
      } finally {
        for (const c of openClients) c.close();
        await broker.stop();
      }
    }
  });

  it('hands over on SIGUSR2: takes nobody new, lets publishers go one after the other without a last will, subscribers last, and stays until it is stopped', async () => {
    const broker = await startBroker({ HAND_OVER_SECONDS: '2', SUBSCRIBER_1: 'admin:secret:1:5', NEW_KEYS_PER_IP_PER_HOUR: '0' });
    const openClients: TestMqttClient[] = [];
    try {
      const { client: admin } = await TestMqttClient.connect(broker.port, 'ingestor', 'admin', 'secret');
      openClients.push(admin);
      await admin.subscribe(['meshcore/+/+/packets', 'meshcore/+/+/status']);
      const publishers = await Promise.all(Array.from({ length: 10 }, async (_, i) => {
        const k = makeKeypair();
        const { client, connack } = await TestMqttClient.connect(broker.port, `pub-${i}`, `v1_${k.pubHex}`, k.makeToken());
        assert.equal(connack, 0);
        openClients.push(client);
        return { k, client };
      }));

      const startedAt = Date.now();
      const leftAt: number[] = [];
      for (const { client } of publishers) void client.onClose.then(() => leftAt.push(Date.now() - startedAt));
      let adminLeftAt = 0;
      void admin.onClose.then(() => { adminLeftAt = Date.now() - startedAt; });
      const exited = new Promise<number | null>(resolve => broker.proc.once('exit', resolve));
      broker.proc.kill('SIGUSR2');

      await new Promise(resolve => setTimeout(resolve, 600));
      assert.ok(leftAt.length >= 1 && leftAt.length <= 5, `${leftAt.length} of 10 left after 0.6 s of 2 s`);
      await assert.rejects(TestMqttClient.connect(broker.port, 'late', 'admin', 'secret'), 'nobody new gets in');
      const { k, client } = publishers.at(-1)!;
      client.send(mqttPublish(`meshcore/SEA/${k.pubHex}/packets`, JSON.stringify({ origin_id: k.pubHex, raw: 'aabbcc' }), 0));
      await admin.nextPublish(m => m.topic === `meshcore/SEA/${k.pubHex}/packets`);

      await admin.onClose;
      assert.equal(broker.proc.exitCode, null, 'it is empty, and still there');
      broker.proc.kill('SIGTERM');
      assert.equal(await exited, 0);
      assert.equal(leftAt.length, 10);
      assert.ok(leftAt.at(-1)! >= 1500, `the last publisher stayed for ${leftAt.at(-1)} ms`);
      assert.ok(adminLeftAt >= leftAt.at(-1)!, 'the subscriber hears everybody until the end');
      assert.deepEqual(admin.takePublishes().filter(m => m.topic.endsWith('/status')), [], 'nobody is announced as offline');
    } finally {
      for (const c of openClients) c.close();
      await broker.stop();
    }
  });

  it('takes a hand-over back on a second SIGUSR2: who is still here stays, and new ones get in; SIGTERM in the middle ends at once', async () => {
    const broker = await startBroker({ HAND_OVER_SECONDS: '20', SUBSCRIBER_1: 'admin:secret:1:5', NEW_KEYS_PER_IP_PER_HOUR: '0' });
    const openClients: TestMqttClient[] = [];
    try {
      const publishers = await Promise.all(Array.from({ length: 10 }, async (_, i) => {
        const k = makeKeypair();
        const { client } = await TestMqttClient.connect(broker.port, `pub-${i}`, `v1_${k.pubHex}`, k.makeToken());
        openClients.push(client);
        return client;
      }));
      let left = 0;
      for (const client of publishers) void client.onClose.then(() => { left++; });
      const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
      broker.proc.kill('SIGUSR2');
      await wait(700);
      await assert.rejects(TestMqttClient.connect(broker.port, 'late', 'admin', 'secret'), 'nobody new gets in');
      broker.proc.kill('SIGUSR2');
      await wait(300);
      const stayed = 10 - left;
      assert.ok(stayed >= 8, `${stayed} of 10 stayed`);
      const { client: admin, connack } = await TestMqttClient.connect(broker.port, 'ingestor', 'admin', 'secret');
      openClients.push(admin);
      assert.equal(connack, 0);
      await wait(2500);
      assert.equal(10 - left, stayed, 'nobody else is sent away');

      broker.proc.kill('SIGUSR2');
      await wait(300);
      const startedAt = Date.now();
      const exited = new Promise<number | null>(resolve => broker.proc.once('exit', resolve));
      broker.proc.kill('SIGTERM');
      assert.equal(await exited, 0);
      assert.ok(Date.now() - startedAt < 2000, 'an ordinary stop is quick');
    } finally {
      for (const c of openClients) c.close();
      await broker.stop();
    }
  });

  it('publishes connected subscriber stats on $SYS/broker/subscribers to admin subscribers only', async () => {
    const broker = await startBroker({
      SUBSCRIBER_1: 'admin:secret:1:5',
      SUBSCRIBER_2: 'fulluser:fullpass:2:5',
      SUBSCRIBER_3: 'limiteduser:limpass:3:5',
    });
    const openClients: TestMqttClient[] = [];
    try {
      const { client: admin, connack: adminAck } = await TestMqttClient.connect(broker.port, 'mon', 'admin', 'secret', { 'cf-connecting-ip': '198.51.100.1' });
      const { client: fullUser, connack: fullAck } = await TestMqttClient.connect(broker.port, 'full-1', 'fulluser', 'fullpass', { 'cf-connecting-ip': '198.51.100.2' });
      const { client: limitedUser, connack: limAck } = await TestMqttClient.connect(broker.port, 'lim-1', 'limiteduser', 'limpass', { 'cf-connecting-ip': '198.51.100.3' });
      openClients.push(admin, fullUser, limitedUser);
      assert.equal(adminAck, 0);
      assert.equal(fullAck, 0);
      assert.equal(limAck, 0);

      assert.deepEqual(await admin.subscribe(['$SYS/broker/subscribers']), [0]);
      assert.deepEqual(await fullUser.subscribe(['$SYS/broker/subscribers', '#']), [0, 0]);
      assert.deepEqual(await limitedUser.subscribe(['$SYS/#', 'meshcore/SEA/+/packets']), [0, 0]);

      const waitForSnapshot = async (predicate: (snap: { timestamp: number; connections: any[] }) => boolean) => {
        const msg = await admin.nextPublish(m => {
          if (m.topic !== '$SYS/broker/subscribers') return false;
          return predicate(JSON.parse(m.payload));
        }, 3000);
        return JSON.parse(msg.payload) as { timestamp: number; connections: any[] };
      };

      const initial = await waitForSnapshot(s => s.connections.some(c => c.username === 'limiteduser' && c.subscriptions.includes('meshcore/SEA/+/packets')));
      assert.equal(typeof initial.timestamp, 'number');
      const limBefore = initial.connections.find(c => c.username === 'limiteduser');
      assert.equal(limBefore.clientId, 'limiteduser/lim-1');
      assert.equal(limBefore.role, 3);
      assert.equal(typeof limBefore.connectedAt, 'number');
      assert.ok(limBefore.bytesReceived > 0);
      assert.equal(limBefore.messagesDelivered, 0);
      assert.deepEqual(limBefore.subscriptions.sort(), ['$SYS/#', 'meshcore/SEA/+/packets']);

      const k = makeKeypair();
      const { client: pub, connack: pubAck } = await TestMqttClient.connect(broker.port, 'pub-1', `v1_${k.pubHex}`, k.makeToken(), { 'cf-connecting-ip': '203.0.113.50' });
      openClients.push(pub);
      assert.equal(pubAck, 0);

      pub.send(mqttPublish(`meshcore/SEA/${k.pubHex}/packets`, JSON.stringify({ origin_id: k.pubHex, SNR: 9, raw: 'aabbcc' }), 0));
      const delivered = await limitedUser.nextPublish(m => m.topic === `meshcore/SEA/${k.pubHex}/packets`);
      assert.equal(JSON.parse(delivered.payload).SNR, undefined);

      // Unsubscribing updates the subscription list and triggers a fresh snapshot
      await limitedUser.unsubscribe(['$SYS/#'], 2);

      const afterDelivery = await waitForSnapshot(s => {
        const c = s.connections.find(entry => entry.username === 'limiteduser');
        return Boolean(c && c.messagesDelivered >= 1 && !c.subscriptions.includes('$SYS/#'));
      });
      const limAfter = afterDelivery.connections.find(c => c.username === 'limiteduser');
      assert.equal(limAfter.messagesDelivered, 1);
      assert.ok(limAfter.bytesSent > limBefore.bytesSent);
      assert.deepEqual(limAfter.subscriptions, ['meshcore/SEA/+/packets']);

      // Disconnected subscriber disappears from the reported connections
      limitedUser.close();
      await limitedUser.onClose;
      const afterClose = await waitForSnapshot(s => !s.connections.some(c => c.username === 'limiteduser'));
      assert.ok(afterClose.connections.some(c => c.username === 'admin'));
      assert.ok(afterClose.connections.some(c => c.username === 'fulluser'));

      // Non-admin subscribers must never receive $SYS/broker/subscribers
      await assert.rejects(
        fullUser.nextPublish(m => m.topic.startsWith('$SYS/'), 300),
        /Timed out/,
      );
    } finally {
      for (const c of openClients) c.close();
      await broker.stop();
    }
  });

  it('delivers only the listed regions to a subscriber, whatever it subscribes to', async () => {
    const broker = await startBroker({
      SUBSCRIBER_1: 'admin:secret:1:5:SEA',
      SUBSCRIBER_2: 'regional:pass:2:5:SEA,PDX',
      SUBSCRIBER_3: 'limited:pass:3:D:SEA',
      SUBSCRIBER_4: 'everything:pass:2:5',
      SUBSCRIBER_5: 'mistake:pass:2:5:seattle',
    });
    const clients: TestMqttClient[] = [];
    try {
      // What each subscribes to, and the answer: 128 where it could not get anything
      const topics: Record<string, [string, number][]> = {
        admin: [['meshcore/#', 0]],
        regional: [['meshcore/#', 0], ['meshcore/LAX/+/packets', 128], ['+/LAX/#', 128]],
        limited: [['#', 0]],
        everything: [['meshcore/#', 0]],
        mistake: [['meshcore/#', 128], ['meshcore/SEA/#', 128]],
      };
      const subscribers: Record<string, TestMqttClient> = {};
      for (const [name, filters] of Object.entries(topics)) {
        const { client, connack } = await TestMqttClient.connect(broker.port, name, name, name === 'admin' ? 'secret' : 'pass');
        clients.push(client);
        assert.equal(connack, 0);
        assert.deepEqual(await client.subscribe(filters.map(([filter]) => filter)), filters.map(([, answer]) => answer));
        subscribers[name] = client;
      }

      const k = makeKeypair();
      const { client: pub, connack } = await TestMqttClient.connect(broker.port, 'pub', `v1_${k.pubHex}`, k.makeToken());
      clients.push(pub);
      assert.equal(connack, 0);
      const sent = ['LAX', 'SEA', 'test', 'PDX'].flatMap(region =>
        ['raw', 'packets', 'status'].map(subtopic => `meshcore/${region}/${k.pubHex}/${subtopic}`));
      for (const topic of sent) {
        pub.send(mqttPublish(topic, JSON.stringify({ origin_id: k.pubHex, SNR: 9 })));
      }

      // The unrestricted subscribers have the last message, so the others were offered them all
      const last = sent[sent.length - 1];
      await subscribers.admin.nextPublish(m => m.topic === last);
      await subscribers.everything.nextPublish(m => m.topic === last);
      await new Promise(resolve => setTimeout(resolve, 200));

      const received = (name: string) => new Set(subscribers[name].takePublishes().map(m => m.topic.split('/')[1]));
      assert.deepEqual(received('admin'), new Set(['LAX', 'SEA', 'test', 'PDX']));
      assert.deepEqual(received('everything'), new Set(['LAX', 'SEA', 'test', 'PDX']));
      assert.deepEqual(received('regional'), new Set(['SEA', 'PDX']));
      assert.deepEqual(received('limited'), new Set(['SEA']));
      assert.deepEqual(received('mistake'), new Set());
      assert.match(broker.logs.join(''), /Ignored invalid regions for mistake: seattle/);
    } finally {
      for (const c of clients) c.close();
      await broker.stop();
    }
  });
});

describe('Managed subscribers', () => {
  const SET = '$SYS/broker/subscribers/set';
  const STATS = '$SYS/broker/subscribers';
  const entry = (username: string, passwords: string[], allow: string[], more: object = {}) =>
    ({ username, passwords: passwords.map(p => hashPassword(p)), role: 2, maxConnections: 2, allow, ...more });

  /** A broker with an admin connected, and helpers for the list and for other clients */
  async function setUp(env: Record<string, string> = {}) {
    const broker = await startBroker({ SUBSCRIBER_1: 'admin:secret:1:5', SUBSCRIBER_2: 'fromenv:envpass:2:2', ...env });
    const clients: TestMqttClient[] = [];
    const connect = async (username: string, password: string, ip = '198.51.100.7') => {
      const { client, connack } = await TestMqttClient.connect(broker.port, `c${clients.length}`, username, password, { 'cf-connecting-ip': ip });
      clients.push(client);
      return { client, accepted: connack === 0 };
    };
    const { client: admin } = await connect('admin', 'secret', '198.51.100.1');
    await admin.subscribe([STATS]);
    /** The next report that fits. Older ones are dropped, so each call sees what happened since the last. */
    const stats = async (wanted: (list: { version: string | null; error?: string }, snapshot: any) => boolean) => {
      for (;;) {
        const snapshot = JSON.parse((await admin.nextPublish(m => m.topic === STATS, 3000)).payload);
        if (wanted(snapshot.list, snapshot)) return snapshot;
      }
    };
    const send = (version: string, subscribers: unknown) => admin.send(mqttPublish(SET, JSON.stringify({ version, subscribers })));
    const apply = async (version: string, subscribers: unknown) => {
      send(version, subscribers);
      return stats(list => list.version === version && !list.error);
    };
    const stop = async () => {
      for (const c of clients) c.close();
      await broker.stop();
    };
    return { broker, admin, connect, stats, send, apply, stop };
  }

  it('replaces SUBSCRIBER_N, filters by allow and deny, and is not passed on', async () => {
    const t = await setUp();
    try {
      assert.equal((await t.stats(() => true)).list.version, null);
      const { client: watcher } = await t.connect('admin', 'secret');
      await watcher.subscribe(['$SYS/#']);
      const { client: fromEnv, accepted } = await t.connect('fromenv', 'envpass');
      assert.equal(accepted, true);

      await t.apply('v1', [
        entry('everywhere', ['pw'], ['meshcore/+/+/status']),
        entry('mixed', ['pw'], ['meshcore/+/+/status', 'meshcore/{SEA,PDX}/+/packets'], { role: 3 }),
        entry('denied', ['pw'], ['#'], { deny: ['meshcore/+/+/raw', 'meshcore/LAX/#'] }),
        entry('nothing', ['pw'], []),
      ]);
      await fromEnv.onClose;
      assert.equal((await t.connect('fromenv', 'envpass')).accepted, false);
      assert.equal((await t.connect('everywhere', 'wrong')).accepted, false);

      const names = ['everywhere', 'mixed', 'denied', 'nothing'];
      const subscribers: Record<string, TestMqttClient> = {};
      for (const name of names) {
        const login = await t.connect(name, 'pw');
        assert.equal(login.accepted, true, name);
        assert.equal((await login.client.subscribe(['#', '$SYS/#']))[0], name === 'nothing' ? 128 : 0);
        subscribers[name] = login.client;
      }
      // Only the filters that could not deliver anything are refused, and nobody is disconnected
      assert.deepEqual(await subscribers.mixed.subscribe(['meshcore/+/+/raw', 'meshcore/+/+/packets', 'meshcore/LAX/+/packets'], 2), [128, 0, 128]);
      assert.deepEqual(await subscribers.denied.subscribe(['meshcore/+/+/raw', 'meshcore/LAX/#', 'meshcore/LAX/+/raw', 'meshcore/+/+/status'], 2), [128, 128, 128, 0]);
      for (const name of names) assert.equal(subscribers[name].closed, false, name);
      await t.admin.subscribe(['meshcore/#'], 2);

      const k = makeKeypair();
      const { client: pub } = await t.connect(`v1_${k.pubHex}`, k.makeToken(), '203.0.113.5');
      const topics = ['LAX', 'SEA'].flatMap(region => ['raw', 'packets', 'status'].map(kind => `${region}/${kind}`));
      for (const topic of topics) {
        const [region, kind] = topic.split('/');
        pub.send(mqttPublish(`meshcore/${region}/${k.pubHex}/${kind}`, JSON.stringify({ origin_id: k.pubHex, SNR: 9 })));
      }
      await t.admin.nextPublish(m => m.topic === `meshcore/SEA/${k.pubHex}/status`);
      await new Promise(resolve => setTimeout(resolve, 200));

      const received = (name: string) => subscribers[name].takePublishes().map(m => m.topic.replace(/^meshcore\/|[0-9A-F]{64}\//g, '')).sort();
      const mixed = subscribers.mixed.takePublishes();
      assert.deepEqual(mixed.map(m => m.topic.split('/').filter((_, i) => i % 2).join('/')).sort(), ['LAX/status', 'SEA/packets', 'SEA/status']);
      assert.ok(mixed.filter(m => m.topic.endsWith('/packets')).every(m => !('SNR' in JSON.parse(m.payload))));
      assert.deepEqual(received('everywhere'), ['LAX/status', 'SEA/status']);
      assert.deepEqual(received('denied'), ['SEA/packets', 'SEA/status']);
      assert.deepEqual(received('nothing'), []);
      assert.ok(watcher.takePublishes().every(m => m.topic !== SET));
    } finally {
      await t.stop();
    }
  });

  it('keeps connections whose password is still listed, and drops the others', async () => {
    const t = await setUp();
    try {
      await t.apply('v1', [entry('app', ['old'], ['#'], { maxConnections: 3 }), entry('other', ['pw'], ['#'])]);
      const { client: old } = await t.connect('app', 'old');
      const { client: other } = await t.connect('other', 'pw');

      // Both passwords work, and hashing again with another salt does not matter
      await t.apply('v2', [entry('app', ['new', 'old'], ['#'], { maxConnections: 3 }), entry('other', ['pw'], ['#'])]);
      const { client: fresh, accepted } = await t.connect('app', 'new');
      const { client: newest } = await t.connect('app', 'new');
      assert.equal(accepted, true);
      assert.equal(old.closed, false);

      await t.apply('v3', [entry('app', ['new'], ['#'], { maxConnections: 1 }), entry('other', [], ['#'])]);
      await Promise.all([old.onClose, other.onClose, newest.onClose]);
      assert.equal(fresh.closed, false);
      assert.equal((await t.connect('app', 'old')).accepted, false);

      // A subscriber that is turned off may keep trying without its address getting blocked
      for (let i = 0; i < 12; i++) assert.equal((await t.connect('other', 'pw', '203.0.113.9')).accepted, false);
      const k = makeKeypair();
      assert.equal((await t.connect(`v1_${k.pubHex}`, k.makeToken(), '203.0.113.9')).accepted, true);
    } finally {
      await t.stop();
    }
  });

  it('refuses a bad list as a whole, and lists that are not from an admin', async () => {
    const t = await setUp();
    try {
      await t.apply('good', [entry('app', ['pw'], ['#'])]);
      const { client: app } = await t.connect('app', 'pw');

      const { passwords } = entry('secret', ['pw'], []);
      t.send('bad', [entry('fine', ['pw'], ['#']), { ...entry('boss', [], ['#']), passwords, role: 1 }]);
      const refused = await t.stats(list => Boolean(list.error));
      assert.deepEqual(refused.list, { version: 'good', error: 'List refused: subscriber 2: role must be 2 or 3' });
      t.send('bad', [entry('admin', ['pw'], ['#'])]);
      await t.stats(list => list.version === 'good' && list.error === 'List refused: admin is an admin');
      t.admin.send(mqttPublish(SET, `${passwords[0]} {`));
      const before = await t.stats(list => list.version === 'good' && list.error === 'List refused: not valid JSON');
      assert.ok(!t.broker.logs.join('').includes(passwords[0].split(':')[1]));
      assert.equal(app.closed, false);

      // Anyone else who tries it loses the session, and the list stays
      const connected = (snapshot: any) => snapshot.connections.some((c: any) => c.username === 'app');
      assert.ok(connected(before));
      app.send(mqttPublish(SET, JSON.stringify({ version: 'mine', subscribers: [] })));
      assert.equal((await t.stats((_, snapshot) => !connected(snapshot))).list.version, 'good');
      assert.equal((await t.connect('app', 'pw')).accepted, true);
    } finally {
      await t.stop();
    }
  });

  it('keeps the list for the next start, and an empty message goes back to SUBSCRIBER_N', async () => {
    const path = join(dir, 'kept.json');
    let t = await setUp({ SUBSCRIBERS_PATH: path });
    try {
      await t.apply('v7', [entry('app', ['pw'], ['#'])]);
      assert.equal(statSync(path).mode & 0o777, 0o600);
      assert.ok(!existsSync(`${path}.tmp`) && !readFileSync(path, 'utf8').includes('"pw"'));
    } finally {
      await t.stop();
    }

    t = await setUp({ SUBSCRIBERS_PATH: path });
    try {
      assert.equal((await t.stats(() => true)).list.version, 'v7');
      const { client: app, accepted } = await t.connect('app', 'pw');
      assert.equal(accepted, true);
      assert.equal((await t.connect('fromenv', 'envpass')).accepted, false);

      t.admin.send(mqttPublish(SET, ''));
      assert.equal((await t.stats(l => l.version === null)).list.error, undefined);
      await app.onClose;
      assert.equal((await t.connect('fromenv', 'envpass')).accepted, true);
      assert.ok(!existsSync(path));
    } finally {
      await t.stop();
    }

    writeFileSync(path, '{"version":"v8","subscr');
    t = await setUp({ SUBSCRIBERS_PATH: path });
    try {
      const { list } = await t.stats(() => true);
      assert.equal(list.version, null);
      assert.match(list.error, /Could not load .*not valid JSON/);
      assert.equal((await t.connect('fromenv', 'envpass')).accepted, true);
    } finally {
      await t.stop();
    }
  });
});
