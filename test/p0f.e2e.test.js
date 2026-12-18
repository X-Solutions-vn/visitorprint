// Real p0f 3 (https://lcamtuf.coredump.cx/p0f3/, LGPL-2.1, its own process) on a Linux host, watching loopback, e.g. as root:
//   p0f -i any -s /run/p0f.sock
// then: P0F_SOCKET=/run/p0f.sock node --test test/p0f.e2e.test.js
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from '../src/server.js';
import { openStore } from '../src/store.js';
import { openP0f } from '../src/network.js';

const socket = process.env.P0F_SOCKET;
const body = readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8');

test('real p0f: a Windows User-Agent sent from this Linux host is an OS mismatch', { skip: !socket && 'P0F_SOCKET not set' }, async () => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: 's', apiKey: 'k', p0f: openP0f(socket) });
  const { url } = await app.listen(0, '127.0.0.1');
  try {
    const res = await fetch(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': JSON.parse(body).botd.userAgent.value }, body });
    const event = store.getEvent((await res.json()).requestId);
    assert.equal(event.tcp?.os, 'Linux');
    // A long-running p0f may have flagged loopback as shared (many processes, one address); then the check is skipped.
    assert.equal(event.vpn?.methods.osMismatch ?? null, event.tcp.shared ? null : true);
  } finally { await app.close(); store.close(); }
});
