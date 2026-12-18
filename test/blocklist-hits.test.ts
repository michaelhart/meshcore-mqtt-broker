import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { BlocklistHits, tokenClaims } from '../src/blocklist-hits.js';

const KEY = 'AB'.repeat(32);
const dir = mkdtempSync(join(tmpdir(), 'blocklist-hits-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const read = (path: string) => readFileSync(path, 'utf8').trim().split('\n').map(l => JSON.parse(l));

describe('BlocklistHits', () => {
  it('writes the key, address and token claims of a refused login, and logs a new key/address pair once', async () => {
    const path = join(dir, `hits-${++n}.jsonl`); const logs: string[] = []; let t = 1_700_000_000_000;
    const hits = new BlocklistHits(path, 600_000, l => logs.push(l), () => t);
    const token = `x.${Buffer.from(JSON.stringify({ publicKey: KEY, aud: 'mqtt-us-v1.letsmesh.net', email: 'a@b.test', iat: 5, nested: { no: 1 } })).toString('base64url')}.sig`;
    assert.equal(hits.record({ kind: 'login', key: KEY, ip: '23.234.100.177', claims: tokenClaims(token), country: 'US', userAgent: 'mqtt' }), true);
    t += 1000;
    assert.equal(hits.record({ kind: 'login', key: KEY, ip: '23.234.100.177' }), false);
    assert.equal(hits.record({ kind: 'login', key: KEY, ip: '23.162.8.160' }), true);
    await hits.idle();
    const lines = read(path);
    assert.equal(lines.length, 2);
    assert.deepEqual(lines[0].claims, { publicKey: KEY, aud: 'mqtt-us-v1.letsmesh.net', email: 'a@b.test', iat: 5 });
    assert.equal(lines[0].ip, '23.234.100.177'); assert.equal(lines[0].key, KEY); assert.equal(lines[0].country, 'US');
    assert.equal(lines[1].ip, '23.162.8.160');
    assert.equal(logs.length, 2);
  });

  it('counts repeats inside the window and writes them with the next line', async () => {
    const path = join(dir, `hits-${++n}.jsonl`); let t = 1_700_000_000_000;
    const hits = new BlocklistHits(path, 600_000, () => {}, () => t);
    hits.record({ kind: 'connection', ip: '1.2.3.4' });
    for (let i = 0; i < 5; i++) { t += 1000; hits.record({ kind: 'connection', ip: '1.2.3.4' }); }
    t += 600_000; hits.record({ kind: 'connection', ip: '1.2.3.4' });
    await hits.idle();
    const lines = read(path);
    assert.equal(lines.length, 2);
    assert.equal(lines[1].repeatsSinceLastLine, 5);
    assert.equal(lines[0].key, undefined);
  });

  it('rotates a file over the size limit and survives an unwritable path', async () => {
    const path = join(dir, `hits-${++n}.jsonl`); let t = 0;
    const hits = new BlocklistHits(path, 1, () => {}, () => (t += 10), 100);
    for (let i = 0; i < 6; i++) { hits.record({ kind: 'connection', ip: `10.0.0.${i}` }); await hits.idle(); }
    assert.ok(existsSync(`${path}.1`));
    const logs: string[] = [];
    const bad = new BlocklistHits(join(dir, 'missing-dir', 'x.jsonl'), 1, l => logs.push(l));
    bad.record({ kind: 'connection', ip: '10.0.0.9' }); await bad.idle();
    assert.ok(logs.some(l => l.includes('Could not write')));
  });

  it('tokenClaims ignores anything that is not a JWT payload object', () => {
    assert.equal(tokenClaims('nope'), undefined);
    assert.equal(tokenClaims(`a.${Buffer.from('[1]').toString('base64url')}.c`), undefined);
    assert.equal(tokenClaims(undefined), undefined);
    assert.equal((tokenClaims(`a.${Buffer.from(JSON.stringify({ s: 'x'.repeat(500) })).toString('base64url')}.c`)!.s as string).length, 200);
  });
});
