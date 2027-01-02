import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs, { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { createServer } from '../src/server.js';
import { openStore } from '../src/store.js';

const fx = n => fs.readFileSync(new URL('./fixtures/' + n, import.meta.url));
const TLS = { key: fx('test-key.pem'), cert: fx('test-cert.pem') };
const HUMAN = ['--disable-blink-features=AutomationControlled'];
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0';
const API = 'e2e-key';

// Real Microsoft Edge through playwright-core; the whole suite is skipped on machines without Edge.
const browser = await chromium.launch({ channel: 'msedge', headless: true }).catch(() => null);
let human, app, store, base;

describe('browser end-to-end (Microsoft Edge, TLS)', { skip: !browser && 'Microsoft Edge not installed' }, () => {
before(async () => {
  store = openStore(':memory:');
  app = createServer({ store, tokenSecret: 'e2e', apiKey: API, tls: TLS, ja4plus: true });
  const { port } = await app.listen(0, '127.0.0.1');
  base = 'https://localhost:' + port;
  human = await chromium.launch({ channel: 'msedge', headless: true, args: HUMAN });
});
after(async () => { await browser?.close(); await human?.close(); await app?.close(); store?.close(); });

async function visit(ctx, path = '/', p = null) {
  p ??= await ctx.newPage();
  await p.goto(base + path);
  await p.waitForFunction(() => window.__fp, null, { timeout: 30000 });
  const r = await p.evaluate(() => window.__fp);
  assert.ok(!r.error, 'agent error: ' + r.error);
  const text = await p.textContent('#visitorId');
  await p.close();
  return { ...r, shown: text, ev: store.getEvent(r.requestId) };
}

test('same browser profile keeps its visitorId; event has real Edge JA4', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  let identifyBody;
  ctx.on('request', request => { if (request.url().endsWith('/identify')) identifyBody = request.postData(); });
  const a = await visit(ctx), b = await visit(ctx);
  const sent = JSON.parse(identifyBody);
  assert.match(sent.components.canvas.hash, /^[0-9a-f]{12}$/);
  assert.equal('value' in sent.components.canvas, false);
  assert.ok(Array.isArray(sent.components.moreFonts.value));
  assert.ok(sent.components.moreFonts.value.includes('Consolas'));
  assert.ok(Buffer.byteLength(identifyBody) < 12000);
  assert.match(a.visitorId, /^[0-9a-f]{20}$/);
  assert.equal(a.shown, a.visitorId);
  assert.equal(a.visitorFound, false);
  assert.equal(b.visitorId, a.visitorId);
  assert.equal(b.visitorFound, true);
  assert.equal(b.ev.method, 'stored');
  assert.match(a.ev.ja4, /^t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$/, 'real Edge ClientHello (first offered ALPN is h2)');
  // The agent's fetch: POST over HTTP/1.1 with the page as Referer; the visitor cookie from the second visit on.
  assert.match(a.ev.ja4h, /^po11nr\d{2}[0-9a-z]{4}_[0-9a-f]{12}_0{12}_0{12}$/);
  assert.match(b.ev.ja4h, /^po11cr\d{2}[0-9a-z]{4}_[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$/);
  assert.equal(b.ev.ja4h.slice(6, 13) + b.ev.ja4h.split('_')[1], a.ev.ja4h.slice(6, 13) + a.ev.ja4h.split('_')[1], 'same headers, cookie aside');
  assert.deepEqual(a.ev.bot, { result: 'bad', kind: 'headless_chrome' });
  assert.deepEqual(a.ev.tampering, { result: false, reasons: [] });
  await ctx.close();
});

test('cookie cleared -> restored from localStorage; cookie + localStorage cleared -> restored from IndexedDB', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const a = await visit(ctx);
  await ctx.clearCookies();
  const b = await visit(ctx);
  assert.equal(b.visitorId, a.visitorId);
  assert.equal(b.ev.method, 'stored');
  await ctx.clearCookies();
  const p = await ctx.newPage();
  await p.goto(base + '/agent.js');
  await p.evaluate(() => localStorage.clear());
  await p.close();
  const c = await visit(ctx);
  assert.equal(c.visitorId, a.visitorId);
  assert.equal(c.ev.method, 'stored', 'only IndexedDB still held the token');
  await ctx.close();
});

test('two tabs opened together at a first visit are both verified, and so is the next visit', async () => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: 'e2e', apiKey: API, tls: TLS });
  const { port } = await app.listen(0, '127.0.0.1');
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    // A slow answer: without waiting for each other both tabs would have asked by then.
    await ctx.route('**/identify', async route => { await new Promise(resolve => setTimeout(resolve, 500)); await route.continue(); });
    const open = async () => {
      const page = await ctx.newPage();
      await page.goto('https://localhost:' + port + '/');
      await page.waitForFunction(() => window.__fp, null, { timeout: 30000 });
      return store.getEvent(await page.evaluate(() => window.__fp.requestId));
    };
    const events = [...await Promise.all([open(), open()]), await open()];
    assert.deepEqual(events.map(event => event.method).sort(), ['new', 'stored', 'stored']);
    assert.deepEqual(events.map(event => event.verified), [true, true, true]);
    assert.equal(new Set(events.map(event => event.visitorId)).size, 1);
  } finally { await ctx.close(); await app.close(); store.close(); }
});

test('get() gives up when the server does not answer', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  // The agent's 10 s pass in 0.2 s.
  await ctx.addInitScript(() => { const timeout = AbortSignal.timeout.bind(AbortSignal); AbortSignal.timeout = ms => timeout(ms / 50); });
  await ctx.route('**/identify', () => {});
  const p = await ctx.newPage();
  await p.goto(base);
  await p.waitForFunction(() => window.__fp, null, { timeout: 10000 });
  assert.match(await p.evaluate(() => window.__fp.error), /timed out/);
  await ctx.close();
});

test('phone emulation in the developer tools keeps the visitorId', async () => {
  const firstContext = await browser.newContext({ ignoreHTTPSErrors: true, viewport: null });
  const first = await visit(firstContext);
  const emulate = async (userAgent, userAgentMetadata) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: null });
    const page = await context.newPage();
    const session = await context.newCDPSession(page);
    await session.send('Emulation.setUserAgentOverride', { userAgent, userAgentMetadata });
    await session.send('Emulation.setDeviceMetricsOverride', { width: 412, height: 915, deviceScaleFactor: 2.625, mobile: true, screenWidth: 412, screenHeight: 915, screenOrientation: { type: 'portraitPrimary', angle: 0 } });
    await session.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 1 });
    const result = await visit(context, '/', page);
    await context.close();
    return result;
  };
  const android = await emulate('Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36', { platform: 'Android', platformVersion: '13', architecture: '', model: 'Pixel 7', mobile: true });
  const iphone = await emulate('Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1', { platform: 'iOS', platformVersion: '18.5', architecture: '', model: 'iPhone', mobile: true });
  for (const result of [android, iphone]) {
    assert.equal(result.visitorId, first.visitorId);
    assert.equal(result.ev.method, 'fuzzy');
  }
  await firstContext.close();
});

test('incognito-like fresh context (no storage) -> fuzzy match to the same visitor', async () => {
  const c1 = await browser.newContext({ ignoreHTTPSErrors: true });
  const a = await visit(c1); await c1.close();
  const c2 = await browser.newContext({ ignoreHTTPSErrors: true });
  const b = await visit(c2); await c2.close();
  assert.equal(b.ev.method === 'fuzzy' || b.ev.method === 'stored', true, 'method ' + b.ev.method);
  const c3 = await browser.newContext({ ignoreHTTPSErrors: true, timezoneId: 'Asia/Tokyo', locale: 'ja-JP', viewport: { width: 1000, height: 700 } });
  const c = await visit(c3); await c3.close();
  assert.equal(c.ev.method, 'fuzzy');
  assert.ok(c.confidence.score >= 0.85 && c.confidence.score < 1, 'score ' + c.confidence.score);
  assert.equal(c.visitorFound, true);
  assert.ok([a.visitorId, b.visitorId].includes(c.visitorId));
});

test('different device (spoofed GPU/canvas/audio) -> new visitorId', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  await ctx.addInitScript(() => {
    const td = HTMLCanvasElement.prototype.toDataURL; HTMLCanvasElement.prototype.toDataURL = function (...a) { return td.apply(this, a) + 'AA'; };
    for (const P of [WebGLRenderingContext.prototype, WebGL2RenderingContext.prototype]) { const gp = P.getParameter; P.getParameter = function (p) { return p === 37446 ? 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)' : gp.call(this, p); }; }
    const gcd = AudioBuffer.prototype.getChannelData; AudioBuffer.prototype.getChannelData = function (...a) { const d = gcd.apply(this, a); for (let i = 0; i < d.length; i += 100) d[i] += 1e-4; return d; };
    Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', { get: () => 4 });
  });
  const known = new Set(store.candidates({ ipPrefix: '127.0.0', ja4: null, since: 0 }).map(c => c.visitorId));
  const r = await visit(ctx);
  assert.equal(r.ev.method, 'new');
  assert.equal(known.has(r.visitorId), false);
  assert.deepEqual(r.ev.antiDetectBrowser, { result: true, apis: ['HTMLCanvasElement.toDataURL', 'WebGLRenderingContext.getParameter', 'WebGL2RenderingContext.getParameter', 'AudioBuffer.getChannelData', 'Navigator.hardwareConcurrency'] });
  await ctx.close();
});

test('smart signals from the agent: overrides hidden behind a patched toString, a GPU-less machine, a console listener', async () => {
  // A stealth plugin's trick: a getter whose toString is patched to look native. Caught by the getter accepting a fake instance.
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  await ctx.addInitScript(() => {
    const native = new Map();
    const toString = Function.prototype.toString;
    Function.prototype.toString = new Proxy(toString, { apply: (target, self, args) => native.get(self) ?? Reflect.apply(target, self, args) });
    native.set(Function.prototype.toString, 'function toString() { [native code] }');
    const get = Object.getOwnPropertyDescriptor({ get hardwareConcurrency() { return 4; } }, 'hardwareConcurrency').get;
    native.set(get, 'function get hardwareConcurrency() { [native code] }');
    Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', { get, configurable: true, enumerable: true });
  });
  const stealth = await visit(ctx);
  assert.deepEqual(stealth.ev.antiDetectBrowser, { result: true, apis: ['Navigator.hardwareConcurrency'] });
  await ctx.close();
  const plainContext = await human.newContext({ ignoreHTTPSErrors: true });
  const plain = await visit(plainContext);
  const page = await plainContext.newPage();
  const renderer = await page.evaluate(() => { const gl = document.createElement('canvas').getContext('webgl'); return gl.getParameter(gl.getExtension('WEBGL_debug_renderer_info').UNMASKED_RENDERER_WEBGL); });
  await plainContext.close();
  assert.deepEqual(plain.ev.antiDetectBrowser, { result: false, apis: [] });
  // A CI machine has no GPU, so there it is a virtual machine.
  assert.deepEqual(plain.ev.virtualMachine, { result: /SwiftShader|Basic Render/.test(renderer) }, renderer);
  assert.deepEqual(plain.ev.privacySettings, { result: false });
  // Playwright listens to the console over CDP, as DevTools do.
  assert.deepEqual(plain.ev.developerTools, { result: true });
  // Without a GPU Chromium renders WebGL with SwiftShader, as in a VM without GPU passthrough.
  const noGpu = await chromium.launch({ channel: 'msedge', headless: true, args: ['--disable-gpu'] });
  try {
    const vm = await visit(await noGpu.newContext({ ignoreHTTPSErrors: true }));
    assert.deepEqual(vm.ev.virtualMachine, { result: true });
    assert.ok(vm.ev.suspectScore.result >= 7 + 14 + 8, 'bot, VM, developer tools: ' + vm.ev.suspectScore.result);
  } finally { await noGpu.close(); }
});

test('phones alike in every signal but screen width get different visitorIds', async () => {
  const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
  const phone = async width => {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, isMobile: true, hasTouch: true, deviceScaleFactor: 3, viewport: { width, height: 874 }, userAgent: IPHONE });
    await ctx.addInitScript(() => Object.defineProperty(Navigator.prototype, 'platform', { get: () => 'iPhone' }));
    const r = await visit(ctx); await ctx.close(); return r;
  };
  const pro = await phone(402), e = await phone(390), proAgain = await phone(402);
  assert.equal(pro.ev.signals.phoneScreen.length, 12);
  assert.equal(Object.hasOwn(pro.ev.signals, 'moreFonts'), false);
  assert.equal(e.ev.method, 'new', 'iPhone 17e (390 px) is not merged into the 17 Pro (402 px)');
  assert.notEqual(e.visitorId, pro.visitorId);
  assert.equal(proAgain.ev.method, 'fuzzy');
  assert.equal(proAgain.visitorId, pro.visitorId, 'fresh storage, same phone: score ' + proAgain.confidence.score);
});

test('two phones of one model on two networks of one carrier get two visitorIds; a desktop browser is matched', async () => {
  // Two fresh contexts with one emulated phone are two units of one model: every signal is equal. Each claims its own /24
  // through X-Forwarded-For (the server trusts one proxy), geo puts every address in one ASN, and Edge sends one JA4.
  const own = openStore(':memory:');
  const server = createServer({ store: own, tokenSecret: 'e2e', apiKey: API, tls: TLS, trustProxy: 1, geo: () => ({ asn: 64500 }) });
  const { port } = await server.listen(0, '127.0.0.1');
  const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
  const seen = async (ip, phone) => {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: { 'x-forwarded-for': ip }, ...(phone && { isMobile: true, hasTouch: true, deviceScaleFactor: 3, viewport: { width: 402, height: 874 }, userAgent: IPHONE }) });
    if (phone) await ctx.addInitScript(() => Object.defineProperty(Navigator.prototype, 'platform', { get: () => 'iPhone' }));
    try {
      const p = await ctx.newPage();
      await p.goto('https://localhost:' + port + '/');
      await p.waitForFunction(() => window.__fp, null, { timeout: 30000 });
      const r = await p.evaluate(() => window.__fp);
      assert.ok(!r.error, 'agent error: ' + r.error);
      return { ...r, ev: own.getEvent(r.requestId) };
    } finally { await ctx.close(); }
  };
  try {
    const a = await seen('203.0.113.7', true), b = await seen('198.51.100.7', true), aAgain = await seen('203.0.113.7', true);
    assert.equal(a.ev.ja4, b.ev.ja4);
    assert.equal(b.ev.method, 'new', 'another unit of the model on another network of the carrier');
    assert.notEqual(b.visitorId, a.visitorId);
    assert.equal(aAgain.ev.method, 'fuzzy', 'back on its own address');
    assert.equal(aAgain.visitorId, a.visitorId);
    const pc = await seen('10.1.1.7', false), pcAgain = await seen('10.2.2.7', false);
    assert.equal(pcAgain.ev.method, 'fuzzy', 'a desktop browser without its stored ID on another network of the carrier');
    assert.equal(pcAgain.visitorId, pc.visitorId);
  } finally { await server.close(); own.close(); }
});

test('InPrivate window is reported as incognito when a frame from another site is configured', async () => {
  const path = '/?frame=' + encodeURIComponent(base.replace('localhost', '127.0.0.1') + '/frame.html'); // 127.0.0.1 is another site
  const normal = await browser.newContext({ ignoreHTTPSErrors: true });
  const a = await visit(normal, path), plain = await visit(normal);
  await normal.close();
  assert.equal(a.ev.incognito, false);
  assert.equal(plain.ev.incognito, null, 'no frame configured: Chromium cannot tell');
  // --inprivate opens the first window of a persistent profile as a real InPrivate window (pages created later are normal).
  const dir = mkdtempSync(join(tmpdir(), 'visitorprint-inprivate-'));
  const inprivate = await chromium.launchPersistentContext(dir, { channel: 'msedge', headless: true, ignoreHTTPSErrors: true, args: ['--inprivate'] });
  try {
    const b = await visit(inprivate, path, inprivate.pages()[0]);
    assert.equal(b.ev.incognito, true);
    assert.equal(b.ev.method, 'fuzzy');
    assert.equal(b.visitorId, a.visitorId, 'InPrivate recognised as the same visitor (score ' + b.confidence.score + ')');
    const c = await visit(inprivate, path);
    assert.equal(c.ev.incognito, false, 'a normal window of the same profile');
  } finally { await inprivate.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('an incognito answer that comes after the 3 s wait is sent by the next get()', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  // The probe answers when the test says so. Without userAgentData its answer is the verdict, as in Firefox and Safari.
  await ctx.addInitScript(() => {
    delete Navigator.prototype.userAgentData;
    const getDirectory = StorageManager.prototype.getDirectory;
    const held = new Promise(resolve => { window.answer = resolve; });
    StorageManager.prototype.getDirectory = function () { return window.probe = held.then(() => getDirectory.call(this)); };
  });
  await ctx.route(base + '/late.html', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><script type="module">import { load } from "/agent.js"; window.agent = await load();</script>' }));
  const p = await ctx.newPage();
  await p.goto(base + '/late.html');
  await p.waitForFunction(() => window.agent, null, { timeout: 30000 });
  const sent = async () => store.getEvent((await p.evaluate(() => window.agent.get())).requestId).incognito;
  assert.equal(await sent(), null, 'no answer yet: get() waited until 3 s after load() and no longer');
  await p.evaluate(() => { window.answer(); return window.probe.then(() => {}); });
  assert.equal(await sent(), false);
  await ctx.close();
});

test('input counts: real mouse and keyboard input, and events a page script dispatched', async () => {
  const ctx = await human.newContext({ ignoreHTTPSErrors: true });
  // A page on the server's origin that waits for the visitor before calling get().
  await ctx.route(base + '/input.html', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><input id="q"><script type="module">import { load } from "/agent.js"; window.agent = await load();</script>' }));
  const p = await ctx.newPage();
  await p.goto(base + '/input.html');
  await p.waitForFunction(() => window.agent, null, { timeout: 30000 });
  await p.mouse.move(200, 120, { steps: 5 });
  await p.click('#q');
  await p.keyboard.type('abc');
  await p.evaluate(() => { for (let i = 0; i < 4; i++) document.dispatchEvent(new MouseEvent('mousemove')); document.dispatchEvent(new KeyboardEvent('keydown', { key: 'x' })); });
  const { requestId } = await p.evaluate(() => window.agent.get());
  await ctx.close();
  const { moves, ...rest } = store.getEvent(requestId).behavior;
  assert.ok(moves >= 5, 'moves ' + moves);
  assert.deepEqual(rest, { clicks: 1, keys: 3, touches: 0, synthetic: 5 });
});

test('an endpoint that ends in a slash still reaches the server', async () => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const first = await visit(ctx);
  const p = await ctx.newPage();
  await p.goto(base + '/agent.js');
  for (const endpoint of ['/', base + '/', base + '//']) {
    const { visitorId } = await p.evaluate(async endpoint => (await (await import('/agent.js')).load({ endpoint })).get(), endpoint);
    assert.equal(visitorId, first.visitorId, endpoint);
  }
  await ctx.close();
});

test('non-automated browser is not flagged as bot', async () => {
  const ctx = await human.newContext({ ignoreHTTPSErrors: true, userAgent: UA });
  const r = await visit(ctx);
  assert.deepEqual(r.ev.bot, { result: 'notDetected', kind: null });
  assert.equal(r.ev.userAgent, UA);
  await ctx.close();
});
});
