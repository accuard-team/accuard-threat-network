import assert from 'node:assert/strict';
import dns from 'node:dns';
import { readFileSync, readdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import dgram from 'node:dgram';
import { after, describe, mock, test } from 'node:test';
import { LocalFilter, buildSnapshot } from '../src/index.ts';
import { BAD, DAY, PAYLOAD, T0, TOOL, publisher, sampleRecords } from './helpers.ts';

describe('lookups never touch the network', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tn-offline-'));
  after(() => rmSync(dir, { recursive: true, force: true }));

  test('load and every check run with all network APIs stubbed to fail', async () => {
    const snap = await buildSnapshot(await sampleRecords(), {
      publisher,
      sequence: 1,
      createdAt: T0 + DAY,
    });
    const path = join(dir, 'snap.json');
    writeFileSync(path, JSON.stringify(snap));

    const calls: string[] = [];
    const trap = (name: string) => () => {
      calls.push(name);
      throw new Error(`network used: ${name}`);
    };
    const originalFetch = globalThis.fetch;
    globalThis.fetch = trap('fetch') as unknown as typeof fetch;
    const mocks = [
      mock.method(http, 'request', trap('http.request')),
      mock.method(http, 'get', trap('http.get')),
      mock.method(https, 'request', trap('https.request')),
      mock.method(https, 'get', trap('https.get')),
      mock.method(http2, 'connect', trap('http2.connect')),
      mock.method(net, 'connect', trap('net.connect')),
      mock.method(net, 'createConnection', trap('net.createConnection')),
      mock.method(net.Socket.prototype, 'connect', trap('Socket.connect')),
      mock.method(tls, 'connect', trap('tls.connect')),
      mock.method(dgram, 'createSocket', trap('dgram.createSocket')),
      mock.method(dns, 'lookup', trap('dns.lookup')),
      mock.method(dns, 'resolve', trap('dns.resolve')),
      mock.method(dns.promises, 'lookup', trap('dns.promises.lookup')),
      mock.method(dns.promises, 'resolve', trap('dns.promises.resolve')),
    ];
    try {
      const f = await LocalFilter.load(path, publisher.address, {
        clock: () => T0 + DAY,
        statePath: join(dir, 'state.json'),
      });
      assert.equal(f.checkAddress(BAD, 4663).flagged, true);
      assert.equal(
        f.checkAddress('0x0000000000000000000000000000000000000001', 4663).flagged,
        false,
      );
      assert.equal(f.checkPayload(PAYLOAD).flagged, true);
      assert.equal(f.checkPayload('hello there').flagged, false);
      assert.equal(f.checkTool(TOOL).flagged, true);
      for (let i = 0; i < 1000; i++) f.checkAddress(`0x${i.toString(16).padStart(40, '0')}`, 4663);
    } finally {
      globalThis.fetch = originalFetch;
      for (const m of mocks) m.mock.restore();
    }
    assert.deepEqual(calls, []);
    for (const m of mocks) assert.equal(m.mock.callCount(), 0);
  });

  test('the filter source imports no networking module and calls no fetch', () => {
    const src = join(import.meta.dirname, '../src');
    for (const file of readdirSync(src)) {
      const text = readFileSync(join(src, file), 'utf8');
      assert.doesNotMatch(
        text,
        /from ['"](node:)?(http|https|http2|net|tls|dgram|dns|undici|child_process|worker_threads)['"]/,
        file,
      );
      assert.doesNotMatch(text, /\bfetch\s*\(|XMLHttpRequest|WebSocket|import\s*\(/, file);
    }
  });
});
