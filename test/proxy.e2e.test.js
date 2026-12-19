// Real fingerproxy (wi1dcard/fingerproxy, Apache-2.0) in front of the server, driven by real browsers over HTTP/2.
// Needs FINGERPROXY_BIN (path to the binary). Firefox/WebKit come from Playwright's own builds (install with
// `npx playwright install firefox webkit`); Brave from BRAVE_BIN (its brave.exe or brave); a browser that is not installed is
// skipped.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { connect } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, firefox, webkit } from 'playwright-core';
import { createServer } from '../src/server.js';
import { openStore } from '../src/store.js';

const bin = process.env.FINGERPROXY_BIN;
const fx = name => fileURLToPath(new URL('./fixtures/' + name, import.meta.url));
const waitPort = async port => {
  for (let i = 0; i < 100; i++) {
    if (await new Promise(resolve => connect(port, '127.0.0.1').on('connect', function () { this.destroy(); resolve(true); }).on('error', () => resolve(false)))) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error('fingerproxy did not start');
};

describe('behind real fingerproxy (HTTP/2)', { skip: !bin && 'FINGERPROXY_BIN not set' }, () => {
  let store, app, proxy, base;
  before(async () => {
    store = openStore(':memory:');
    app = createServer({ store, tokenSecret: 'p', apiKey: 'k', fingerproxy: true });
    const { url } = await app.listen(0, '127.0.0.1');
    const port = 20000 + Math.floor(Math.random() * 20000);
    proxy = spawn(bin, ['-listen-addr', '127.0.0.1:' + port, '-forward-url', url, '-cert-filename', fx('test-cert.pem'), '-certkey-filename', fx('test-key.pem'), '-metrics-listen-addr', '127.0.0.1:' + (port + 1)], { stdio: 'ignore' });
    await waitPort(port);
    base = 'https://localhost:' + port;
  });
  after(async () => { proxy?.kill(); await app?.close(); store?.close(); });

  // [name, browser type, launch options, on-disk profile?, HTTP/2 pseudo-header order, incognito verdict, same visitor as]
  const ids = {};
  const cases = [
    ['Edge', chromium, { channel: 'msedge' }, false, 'm,a,s,p', null, null],
    ['Firefox', firefox, {}, false, 'm,p,a,s', false, null],
    ['Firefox private', firefox, { firefoxUserPrefs: { 'browser.privatebrowsing.autostart': true } }, false, 'm,p,a,s', true, 'Firefox'],
    ['WebKit on-disk profile', webkit, {}, true, 'm,s,a,p', false, null],
    ['WebKit ephemeral (private) session', webkit, {}, false, 'm,s,a,p', true, 'WebKit on-disk profile'],
    // Brave randomises canvas, audio and more per profile; Chromium engine, so incognito is unknown without a frame.
    ['Brave', chromium, { executablePath: process.env.BRAVE_BIN }, true, 'm,a,s,p', null, null],
    ['Brave, another profile', chromium, { executablePath: process.env.BRAVE_BIN }, true, 'm,a,s,p', null, 'Brave'],
    ['Brave private window', chromium, { executablePath: process.env.BRAVE_BIN, args: ['--incognito'] }, true, 'm,a,s,p', null, 'Brave'],
  ];
  for (const [name, type, options, persistent, order, incognito, sameAs] of cases) {
    test(name, async t => {
      const dir = persistent ? mkdtempSync(join(tmpdir(), 'visitorprint-profile-')) : null;
      if (name.startsWith('Brave') && !process.env.BRAVE_BIN) return t.skip('BRAVE_BIN not set');
      const browser = await (persistent ? type.launchPersistentContext(dir, { headless: true, ignoreHTTPSErrors: true, ...options }) : type.launch({ headless: true, ...options })).catch(() => null);
      if (!browser) return t.skip(name + ' not installed');
      try {
        const page = persistent ? browser.pages()[0] ?? await browser.newPage() : await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
        await page.goto(base + '/');
        await page.waitForFunction(() => window.__fp, null, { timeout: 30000 });
        const r = await page.evaluate(() => window.__fp);
        assert.ok(!r.error, 'agent error: ' + r.error);
        const ev = store.getEvent(r.requestId);
        assert.match(ev.ja4, /^t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$/);
        assert.equal(ev.http2.split('|')[3], order);
        assert.equal(ev.ip, '127.0.0.1');
        assert.equal(ev.incognito, incognito);
        assert.equal(ev.tampering.reasons.includes('http2_ua_mismatch'), false);
        ids[name] = ev.visitorId;
        if (!sameAs) assert.equal(ev.method, 'new', 'never merged with another engine');
        else if (ids[sameAs]) assert.equal(ev.visitorId, ids[sameAs], 'private window recognised as ' + sameAs + ' (score ' + ev.confidence.score + ')');
      } finally { await browser.close(); if (dir) rmSync(dir, { recursive: true, force: true }); }
    });
  }
});
