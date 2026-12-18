import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, utimesSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { Blocklist, parseBlocklist } from '../src/blocklist.js';

const KEY_A = 'ab'.repeat(32);
const KEY_B = 'C0'.repeat(32);

const dir = mkdtempSync(join(tmpdir(), 'blocklist-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

let fileNumber = 0;
function tempPath(): string {
  return join(dir, `blocklist-${++fileNumber}.txt`);
}

function capture(path: string): { list: Blocklist; lines: string[] } {
  const lines: string[] = [];
  return { list: new Blocklist(path, line => lines.push(line)), lines };
}

/** Write the file and give it a new modification time, as an edit a while later would */
let clock = 1_700_000_000;
function write(path: string, text: string): void {
  writeFileSync(path, text);
  clock += 60;
  utimesSync(path, clock, clock);
}

describe('parseBlocklist', () => {
  it('reads public keys in any case, stored uppercase', () => {
    const parsed = parseBlocklist(`${KEY_A}\n${KEY_B.toLowerCase()}\n${KEY_A.toUpperCase()}\n`);
    assert.deepEqual([...parsed.keys], [KEY_A.toUpperCase(), KEY_B]);
    assert.deepEqual(parsed.counts, { keys: 2, ipv4: 0, ipv6: 0, skipped: 0 });
  });

  it('reads IPv4 and IPv6 addresses and CIDR ranges', () => {
    const parsed = parseBlocklist([
      '203.0.113.7',
      '198.51.100.0/24',
      '2001:db8::1',
      '2001:db8:1::/48',
      '::ffff:192.0.2.9',
      '0.0.0.0/0',
    ].join('\n'));
    assert.deepEqual(parsed.counts, { keys: 0, ipv4: 4, ipv6: 2, skipped: 0 });
    assert.equal(parsed.addresses.check('203.0.113.7', 'ipv4'), true);
    assert.equal(parsed.addresses.check('198.51.100.250', 'ipv4'), true);
    assert.equal(parsed.addresses.check('2001:db8::1', 'ipv6'), true);
    assert.equal(parsed.addresses.check('2001:db8:1:ffff::5', 'ipv6'), true);
    assert.equal(parsed.addresses.check('2001:db8:2::5', 'ipv6'), false);
    assert.equal(parsed.addresses.check('192.0.2.9', 'ipv4'), true);
  });

  it('ignores comments and blank lines', () => {
    const parsed = parseBlocklist([
      '# a comment',
      '',
      '   ',
      `${KEY_A}   # trailing comment`,
      '  203.0.113.7  ',
      '#203.0.113.8',
      '\t',
    ].join('\r\n'));
    assert.deepEqual(parsed.counts, { keys: 1, ipv4: 1, ipv6: 0, skipped: 0 });
    assert.equal(parsed.addresses.check('203.0.113.8', 'ipv4'), false);
  });

  it('skips and counts lines that are not a key, address or range', () => {
    const parsed = parseBlocklist([
      KEY_A.slice(1),            // 63 hex characters
      `${KEY_A}0`,               // 65
      'zz'.repeat(32),
      `v1_${KEY_A}`,
      '203.0.113.256',
      '203.0.113.0/33',
      '2001:db8::/129',
      '203.0.113.0/',
      '203.0.113.0/-1',
      '203.0.113.0/8/8',
      'example.com',
      `${KEY_A} 203.0.113.7`,     // two entries on one line
      '203.0.113.9',             // the one good line
    ].join('\n'));
    assert.deepEqual(parsed.counts, { keys: 0, ipv4: 1, ipv6: 0, skipped: 12 });
    assert.deepEqual(parsed.skippedLines, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    assert.equal(parsed.keys.size, 0);
  });
});

describe('Blocklist', () => {
  it('treats a missing file as an empty list and says so once', () => {
    const { list, lines } = capture(join(dir, 'does-not-exist.txt'));
    assert.equal(list.reload(), true);
    assert.equal(list.reload(), false);
    assert.equal(list.hasKey(KEY_A), false);
    assert.equal(list.hasAddress('203.0.113.7'), false);
    assert.equal(lines.length, 1);
    assert.match(lines[0], /not found/);
  });

  it('checks keys in any case and addresses in either IPv4 form', () => {
    const path = tempPath();
    write(path, `${KEY_A}\n203.0.113.0/24\n2001:db8::/32\n`);
    const { list } = capture(path);
    list.reload();
    assert.equal(list.hasKey(KEY_A.toUpperCase()), true);
    assert.equal(list.hasKey(KEY_A.toLowerCase()), true);
    assert.equal(list.hasKey(KEY_B), false);
    assert.equal(list.hasAddress('203.0.113.77'), true);
    assert.equal(list.hasAddress('::ffff:203.0.113.77'), true);
    assert.equal(list.hasAddress('203.0.114.1'), false);
    assert.equal(list.hasAddress('2001:db8:abcd::1'), true);
    assert.equal(list.hasAddress('2001:db9::1'), false);
    assert.equal(list.hasAddress('unknown'), false);
    assert.equal(list.hasAddress(''), false);
  });

  it('logs one summary line per load with counts by kind and lines skipped', () => {
    const path = tempPath();
    write(path, `# header\n${KEY_A}\n${KEY_B}\n203.0.113.7\n2001:db8::/32\nnot-an-entry\n`);
    const { list, lines } = capture(path);
    list.reload();
    assert.equal(lines.length, 1);
    assert.match(lines[0], /2 public keys, 1 IPv4 and 1 IPv6 addresses or ranges, 1 lines skipped \(line 6\)/);
  });

  it('re-reads the file only when it changes', () => {
    const path = tempPath();
    write(path, `${KEY_A}\n`);
    const { list, lines } = capture(path);
    assert.equal(list.reload(), true);
    assert.equal(list.reload(), false);
    assert.equal(list.reload(), false);
    assert.equal(lines.length, 1);
    assert.equal(list.hasKey(KEY_A), true);

    write(path, `${KEY_B}\n203.0.113.7\n`);
    assert.equal(list.reload(), true);
    assert.equal(list.hasKey(KEY_A), false);
    assert.equal(list.hasKey(KEY_B), true);
    assert.equal(list.hasAddress('203.0.113.7'), true);
    assert.equal(lines.length, 2);

    // Same size and contents but a new modification time: read again, same result
    write(path, `${KEY_B}\n203.0.113.7\n`);
    assert.equal(list.reload(), true);
    assert.equal(list.hasKey(KEY_B), true);
  });

  it('empties the list when the file is removed, and fills it when it comes back', () => {
    const path = tempPath();
    write(path, `${KEY_A}\n`);
    const { list, lines } = capture(path);
    list.reload();
    rmSync(path);
    assert.equal(list.reload(), true);
    assert.equal(list.hasKey(KEY_A), false);
    assert.match(lines[1], /not found/);
    write(path, `${KEY_A}\n`);
    assert.equal(list.reload(), true);
    assert.equal(list.hasKey(KEY_A), true);
  });

  it('keeps the current list when the path cannot be read, and never throws', () => {
    const path = tempPath();
    write(path, `${KEY_A}\n`);
    const { list, lines } = capture(path);
    list.reload();
    rmSync(path);
    mkdirSync(path); // A directory where the file was
    assert.equal(list.reload(), false);
    assert.equal(list.reload(), false);
    assert.equal(list.hasKey(KEY_A), true);
    assert.equal(lines.length, 2); // The error is logged once
    assert.match(lines[1], /Could not read/);
    rmSync(path, { recursive: true });
  });

  it('start() loads at once and calls back after a change', async () => {
    const path = tempPath();
    write(path, '');
    const { list } = capture(path);
    let changes = 0;
    list.start(() => changes++, 20);
    try {
      assert.equal(list.hasKey(KEY_A), false);
      await new Promise(resolve => setTimeout(resolve, 60));
      assert.equal(changes, 0);
      write(path, `${KEY_A}\n`);
      const deadline = Date.now() + 2000;
      while (changes === 0 && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.equal(changes, 1);
      assert.equal(list.hasKey(KEY_A), true);
    } finally {
      list.stop();
    }
  });

  it('survives an error in the change callback', async () => {
    const path = tempPath();
    write(path, '');
    const { list, lines } = capture(path);
    list.start(() => { throw new Error('boom'); }, 10);
    try {
      write(path, `${KEY_A}\n`);
      const deadline = Date.now() + 2000;
      while (!lines.some(line => line.includes('boom')) && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.ok(lines.some(line => line.includes('Error applying the new list: boom')));
      assert.equal(list.hasKey(KEY_A), true);
    } finally {
      list.stop();
    }
  });
});
