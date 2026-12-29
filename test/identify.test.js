import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openStore } from '../src/store.js';
import { signalsFrom } from '../src/match.js';
import { MIN_SIGNALS, ipPrefix, signToken, verifyToken, detectBot, checkTampering, identify, VELOCITY_LIMIT, deviceKey } from '../src/identify.js';

const now = 1_700_000_000_000;
const secret = 'test-secret';
const fixture = JSON.parse(readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const nodeJa4 = 't13d521100_b262b3658495_8e6e362c5eac';

 test('ipPrefix handles IPv4, mapped IPv4, IPv6 and invalid values', () => {
  for (const [ip, want] of [['203.0.113.7','203.0.113'], ['::ffff:203.0.113.7','203.0.113'], ['2001:db8::1','2001:db8:0:0'], ['2001:0DB8:00aa:0001:2:3:4:5','2001:db8:aa:1'], ['::1','0:0:0:0'], ['fe80::','fe80:0:0:0']]) assert.equal(ipPrefix(ip), want);
  for (const ip of ['1.2.3','300.1.1.1','1::2::3','1:2:3:4:5:6:7:8:9','g::1',42,'',null]) assert.equal(ipPrefix(ip), null);
});

test('signed tokens verify IDs and reject invalid tokens without throwing', () => {
  const token = signToken('a.b', secret);
  assert.match(signToken('abc123', 's'), /^abc123\.[0-9a-f]{32}$/);
  assert.equal(verifyToken(token, secret), 'a.b');
  assert.equal(verifyToken(token, 'wrong'), null);
  assert.equal(verifyToken(token.replace('a.b', 'a.c'), secret), null);
  assert.equal(verifyToken(token.slice(0, -1), secret), null);
  for (const bad of [null, 1, '.' + 'a'.repeat(32)]) assert.equal(verifyToken(bad, secret), null);
});

test('BotD detection and tampering', () => {
  assert.deepEqual(detectBot(fixture.botd), { result: 'bad', kind: 'headless_chrome' });
  const clean = structuredClone(fixture.botd);
  clean.userAgent.value = clean.userAgent.value.replace('HeadlessChrome', 'Chrome');
  clean.appVersion.value = clean.appVersion.value.replace('HeadlessChrome', 'Chrome');
  clean.webDriver.value = false;
  assert.deepEqual(detectBot(clean), { result: 'notDetected', kind: null });
  for (const value of [undefined, null, 'x', {}, { userAgent: 'x' }]) assert.equal(detectBot(value).result, 'unknown');
  const notDetected = { result: 'notDetected', kind: null };
  assert.deepEqual(checkTampering({ components: fixture.components, botd: fixture.botd, userAgent: 'curl/8', ja4: nodeJa4, bot: notDetected }).reasons, ['ua_header_mismatch']);
  assert.deepEqual(checkTampering({ components: {}, botd: {}, userAgent: null, ja4: null, bot: notDetected }).reasons, []);
  assert.deepEqual(checkTampering({ components: fixture.components, botd: fixture.botd, userAgent: fixture.botd.userAgent.value, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', bot: detectBot(fixture.botd) }).reasons, []);
  assert.deepEqual(checkTampering({ components: {}, botd: {}, userAgent: 'Mozilla/5.0 Chrome', ja4: nodeJa4, bot: notDetected }).reasons, ['tls_ua_mismatch']);
  assert.deepEqual(checkTampering({ components: { platform: { value: 'Win32' } }, botd: null, userAgent: 'Mozilla/5.0 (Macintosh)', ja4: null, bot: detectBot(null) }).reasons, ['botd_missing', 'platform_mismatch']);
  assert.deepEqual(checkTampering({ components: { platform: { value: 'Win32' } }, botd: {}, userAgent: 'Android Linux', ja4: null, bot: notDetected }).reasons, []);
  // An iPhone showing the desktop site and iPadOS Safari send a Mac User-Agent; FingerprintJS reports the device.
  const mac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15';
  for (const value of ['MacIntel', 'iPhone', 'iPad']) assert.deepEqual(checkTampering({ components: { platform: { value } }, botd: {}, userAgent: mac, ja4: null, bot: notDetected }).reasons, [], value);
  assert.deepEqual(checkTampering({ components: { platform: { value: 'Linux armv8l' } }, botd: {}, userAgent: mac, ja4: null, bot: notDetected }).reasons, ['platform_mismatch']);
});

test('overlap rejects guessed signals but keeps returning visits missing WebGL and audio', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (components, t) => (await identify({ store, body: { components }, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + t })).event;
    const victim = await visit(structuredClone(fixture.components), 0);
    const madeUp = Object.fromEntries(Array.from({ length: 10 }, (_, i) => ['junk' + i, { value: i }]));
    for (const attacker of [madeUp, Object.fromEntries(['localStorage', 'cookiesEnabled', 'platform', 'timezone'].map(name => [name, fixture.components[name]]))]) {
      const event = await visit(attacker, attacker === madeUp ? 1 : 2);
      assert.notEqual(event.visitorId, victim.visitorId);
    }
    const sparse = structuredClone(fixture.components);
    delete sparse.webGlBasics;
    delete sparse.webGlExtensions;
    delete sparse.audio;
    const returning = await visit(sparse, 3);
    assert.equal(returning.visitorId, victim.visitorId);
  } finally { store.close(); }
});

test('GPU, long returns, phones and canvas-less Safari use address and retention rules', async () => {
  const store = openStore(':memory:');
  try {
    const day = 86400000;
    const visit = async (components, ip, t, userAgent = 'Mozilla/5.0 Edge') => (await identify({ store, body: { components }, ip, ja4: nodeJa4, ipInfo: { asn: 64500 }, userAgent, tokenSecret: secret, now: now + t })).event;
    const computer = structuredClone(fixture.components);
    computer.webGlBasics.value = { rendererUnmasked: 'NVIDIA GeForce RTX 4070 (0x00002705) D3D11-31.0.15.1' };
    const first = await visit(computer, '203.0.113.7', 0);
    const updated = structuredClone(computer);
    updated.webGlBasics.value.rendererUnmasked = 'NVIDIA GeForce RTX 4070 (0x00002705) D3D11-32.0.15.2';
    assert.equal((await visit(updated, '203.0.113.7', day)).visitorId, first.visitorId, 'driver update keeps visitor');
    const secondCard = structuredClone(updated);
    secondCard.webGlBasics.value.rendererUnmasked = 'Intel UHD Graphics 620 (KBL GT2)';
    secondCard.webGlBasics.value.renderer = 'Intel UHD Graphics 620';
    assert.equal((await visit(secondCard, '203.0.113.7', 2 * day)).visitorId, first.visitorId, 'second GPU keeps visitor');
    assert.equal((await visit(secondCard, '203.0.113.7', 80 * day)).visitorId, first.visitorId, 'return within 90 days matches');
    assert.equal((await visit(secondCard, '203.0.113.7', 180 * day)).visitorId, first.visitorId, 'return after 100 days matches while its events are kept');
    const phone = structuredClone(fixture.components);
    phone.platform.value = 'iPhone';
    phone.phoneScreen = { value: '402' };
    const iphone = await visit(phone, '203.0.113.7', 181 * day, 'Mozilla/5.0 (iPhone) Mobile');
    assert.notEqual((await visit(phone, '203.0.113.7', 221 * day, 'Mozilla/5.0 (iPhone) Mobile')).visitorId, iphone.visitorId, 'iPhone return after 40 days is new');
    const canvasPair = structuredClone(computer);
    const canvasHome = await visit(canvasPair, '203.0.113.7', 222 * day, 'Mozilla/5.0 Macintosh Safari/17.0');
    const canvasAway = await visit(canvasPair, '198.51.100.7', 223 * day, 'Mozilla/5.0 Macintosh Safari/17.0');
    assert.equal(canvasAway.visitorId, canvasHome.visitorId, 'canvas allows same-ASN match');
    const safari = structuredClone(computer);
    delete safari.canvas;
    const noCanvas = await visit(safari, '203.0.113.7', 224 * day, 'Mozilla/5.0 Macintosh Safari/17.0');
    const stranger = await visit(safari, '192.0.2.7', 225 * day, 'Mozilla/5.0 Macintosh Safari/17.0');
    assert.notEqual(stranger.visitorId, noCanvas.visitorId, 'canvas-less Safari does not ask other network');
  } finally { store.close(); }
});

test('fuzzy match compares the last 3 visits of a candidate, not only the latest', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (change, t) => {
      const body = structuredClone(fixture);
      change(body.components);
      return (await identify({ store, body, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + t })).event;
    };
    const first = await visit(() => {}, 0);
    const travelled = await visit(c => { c.timezone.value = 'Asia/Tokyo'; c.languages.value = [['ja-JP']]; c.dateTimeLocale.value = 'ja-JP'; }, 1);
    assert.equal(travelled.visitorId, first.visitorId);
    // Back home in a private window that hides fonts: 0.84 against the latest (Tokyo) visit, 0.92 against the first one.
    const privateWindow = await visit(c => { c.fonts.value = []; }, 2);
    assert.equal(privateWindow.method, 'fuzzy');
    assert.equal(privateWindow.visitorId, first.visitorId);
  } finally { store.close(); }
});

test('heavy-key first lookup finds returning visitors within 20 rows and falls back for changed signals', async () => {
  const base = openStore(':memory:');
  let calls = 0, maxRows = 0;
  const store = { ...base, candidates(options) { calls++; const rows = base.candidates(options); maxRows = Math.max(maxRows, rows.length); return rows; } };
  try {
    const visit = async (body, t) => identify({ store, body, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + t });
    const first = await visit(structuredClone(fixture), 0);
    for (let i = 0; i < 40; i++) {
      const body = structuredClone(fixture);
      body.components.fonts.value = ['font-' + i];
      base.saveEvent({ requestId: 'other-' + i, visitorId: 'other-' + i, timestamp: now + i + 1, ipPrefix: '203.0.113', signals: signalsFrom({ components: body.components, userAgent: 'Mozilla/5.0 Edge' }) });
    }
    calls = 0; maxRows = 0;
    const returning = await visit(structuredClone(fixture), 50);
    assert.equal(returning.event.visitorId, first.event.visitorId);
    assert.equal(calls, 1);
    assert.ok(maxRows <= 20);
    const changed = structuredClone(fixture);
    changed.components.timezone.value = 'Europe/Paris';
    changed.components.languages.value = [['fr-FR']];
    const fallback = await visit(changed, 51);
    assert.equal(fallback.event.visitorId, first.event.visitorId);
    assert.ok(calls > 1, 'changed signals use full lookup');
  } finally { base.close(); }
});

test('a candidate from the same /24 needs 0.80, one sharing only the ASN or JA4 needs 0.95', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (ip, change = () => {}) => {
      const body = structuredClone(fixture);
      change(body.components);
      return (await identify({ store, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
    };
    const home = await visit('203.0.113.7');
    const away = await visit('198.51.100.7', c => { c.audio.value = 1; }); // a browser update: about 0.93
    assert.equal(away.method, 'new');
    assert.notEqual(away.visitorId, home.visitorId);
    const travelled = c => { c.timezone.value = 'Asia/Tokyo'; c.languages.value = [['ja-JP']]; c.dateTimeLocale.value = 'ja-JP'; }; // about 0.92
    assert.equal((await visit('203.0.113.8', travelled)).visitorId, home.visitorId);
    // The best score that passes its bar wins: an identical visitor sharing the JA4 beats the 0.93 one on this /24.
    assert.equal((await visit('198.51.100.8')).visitorId, home.visitorId);
  } finally { store.close(); }
});

test('on another network a visit that differs in fonts or screen alone matches when no other visitor is near', async () => {
  const visits = async (...changes) => {
    const store = openStore(':memory:');
    try {
      const events = [];
      for (const [i, components] of changes.entries()) {
        const body = structuredClone(fixture);
        for (const [name, value] of Object.entries(components)) body.components[name] = { value };
        events.push((await identify({ store, body, ip: `198.51.${i}.7`, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + i })).event);
      }
      return events;
    } finally { store.close(); }
  };
  const [first, back] = await visits({}, { fonts: [] });
  assert.deepEqual([back.method, back.visitorId, back.verified], ['fuzzy', first.visitorId, false]);
  // Two visitors as near as each other (audio keeps them apart): no telling which one came back.
  const [a, b, unclear] = await visits({ audio: 1, fonts: ['a'] }, { audio: 2, fonts: ['a'] }, { audio: 1, fonts: ['b'] });
  assert.equal(new Set([a, b, unclear].map(event => event.visitorId)).size, 3);
  for (const other of [{ audio: 1 }, { canvas: 1 }, { webGlExtensions: 1 }, { fonts: [], plugins: [] }, { fonts: [], moreFonts: ['x'], timezone: 'Asia/Tokyo' }])
    assert.equal((await visits({}, other))[1].method, 'new', Object.keys(other).join());
});

test('a canvas with noise counts as noise, whatever picture it gives', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (canvas, canvasNoise, ip) => (await identify({ store, body: { ...structuredClone(fixture), components: { ...fixture.components, canvas: { value: canvas } }, checks: { canvasNoise } }, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
    const first = await visit('picture 1', 12, '203.0.113.7');
    assert.equal((await visit('picture 2', 200, '198.51.100.7')).visitorId, first.visitorId);
    assert.equal((await visit('picture 3', 0, '192.0.2.7')).method, 'new', 'no noise: another canvas');
    assert.equal(signalsFrom({ components: {}, canvasNoise: 12 }).canvas, undefined, 'no canvas sent, none made up');
  } finally { store.close(); }
});

test('hardware and timezone gates differ by network, and browser updates still match locally', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (ip, change = () => {}) => {
      const body = structuredClone(fixture);
      change(body.components);
      return (await identify({ store, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
    };
    const home = await visit('203.0.113.7');
    const update = await visit('203.0.113.8', c => { c.canvas.value = 'updated canvas'; c.audio.value = 'updated audio'; });
    assert.deepEqual([update.method, update.visitorId], ['fuzzy', home.visitorId]);
    for (const [key, value] of [['timezone', 'Asia/Tokyo'], ['languages', [['ja-JP']]]]) {
      const isolated = openStore(':memory:');
      try {
        const changedVisit = async (ip, changed = false) => {
          const body = structuredClone(fixture);
          if (changed) body.components[key].value = value;
          return (await identify({ store: isolated, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
        };
        const original = await changedVisit('203.0.113.7');
        const sameNetwork = await changedVisit('203.0.113.8', true);
        assert.equal(sameNetwork.visitorId, original.visitorId, key + ' on same network');
        const across = openStore(':memory:');
        try {
          const add = async (ip, changed) => {
            const body = structuredClone(fixture);
            if (changed) body.components[key].value = value;
            return (await identify({ store: across, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
          };
          await add('203.0.113.7', false);
          const otherNetwork = await add('198.51.100.7', true);
          assert.equal(otherNetwork.method, 'new', key + ' on another network');
        } finally { across.close(); }
      } finally { isolated.close(); }
    }
    const screen = await visit('198.51.100.8', c => { c.screenResolution.value = [1, 2]; });
    assert.equal(screen.method, 'fuzzy');
  } finally { store.close(); }
});

test('wide candidate below its bar cannot hide a passing same-network candidate', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (ip, change = () => {}) => {
      const body = structuredClone(fixture);
      change(body.components);
      return (await identify({ store, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now })).event;
    };
    const first = await visit('203.0.113.7', c => { c.fonts.value = ['a']; c.screenResolution.value = [100, 100]; c.plugins.value = []; });
    const second = await visit('198.51.100.7', c => { c.fonts.value = ['b']; });
    assert.equal(second.method, 'new');
    const third = await visit('203.0.113.7');
    assert.deepEqual([third.method, third.visitorId], ['fuzzy', first.visitorId]);
  } finally { store.close(); }
});

test('a returning visitor is found among more newer visitors of its /24 or ASN than the candidate limit', async () => {
  // A busy network: 600 strangers with the visitor's browser, JA4 and canvas but other fonts and audio (0.86 against it), and
  // 300 with another canvas, all seen after it. Before, only the latest 500 candidate rows were compared: the visitor got a
  // stranger's ID on its /24 and a new one on another /24.
  const ja4 = 't13d1516h2_8daaf6152771_cca3cc876f32', userAgent = 'Mozilla/5.0 Edge';
  for (const returnIp of ['203.0.113.250', '198.51.100.7']) {
    const store = openStore(':memory:');
    try {
      const visit = async (ip, at) => (await identify({ store, body: structuredClone(fixture), ip, ja4, ipInfo: { asn: 64500 }, userAgent, tokenSecret: secret, now: at })).event;
      const first = await visit('203.0.113.7', now - 86400000);
      for (let i = 0; i < 900; i++) {
        const components = structuredClone(fixture.components);
        for (const name of i < 600 ? ['fonts', 'audio'] : ['canvas']) components[name] = { value: name + i };
        store.saveEvent({ requestId: 's' + i, visitorId: 's' + i, timestamp: now - 1000 + i, ipPrefix: '203.0.113', ja4, ipInfo: { asn: 64500 }, signals: signalsFrom({ components, ja4, userAgent }) });
      }
      const back = await visit(returnIp, now);
      assert.deepEqual([back.method, back.visitorId], ['fuzzy', first.visitorId], returnIp);
    } finally { store.close(); }
  }
});

test('phones match only on their own IPv4 address; computers match across the /24', async () => {
  // Visits with every signal equal from one carrier (ASN) and JA4: a first visit, another network, the first /24 again.
  const visits = async (userAgent, maxTouchPoints) => {
    const store = openStore(':memory:');
    try {
      const body = structuredClone(fixture);
      body.components.touchSupport = { value: { maxTouchPoints, touchEvent: maxTouchPoints > 0, touchStart: maxTouchPoints > 0 } };
      const visit = async ip => (await identify({ store, body: structuredClone(body), ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent, tokenSecret: secret, now })).event;
      const first = await visit('203.0.113.7');
      return [first, await visit('198.51.100.7'), await visit('203.0.113.9'), await visit('203.0.113.7')].map(e => (e.visitorId === first.visitorId ? e.method : 'another id'));
    } finally { store.close(); }
  };
  const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15';
  const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
  const ANDROID = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36';
  assert.deepEqual(await visits(IPHONE, 5), ['new', 'another id', 'another id', 'fuzzy']);
  assert.deepEqual(await visits(ANDROID, 5), ['new', 'another id', 'another id', 'fuzzy']);
  assert.deepEqual(await visits(MAC, 5), ['new', 'another id', 'another id', 'fuzzy'], 'iPadOS: a Mac User-Agent with a touch screen');
  assert.deepEqual(await visits(MAC, 0), ['new', 'fuzzy', 'fuzzy', 'fuzzy'], 'a Mac still matches on other networks');
  const LINUX = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
  const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
  assert.deepEqual(await visits(LINUX, 5), ['new', 'another id', 'another id', 'fuzzy'], 'an Android tablet showing the desktop site');
  assert.deepEqual(await visits(WINDOWS, 10), ['new', 'fuzzy', 'fuzzy', 'fuzzy'], 'a Windows laptop with a touch screen still matches on other networks');
});

test('simultaneous first visits of one browser get one visitorId, also with a store that answers later', async () => {
  const lite = openStore(':memory:');
  // Like Postgres: every call waits for the event loop before answering.
  const later = Object.fromEntries(Object.entries(lite).map(([name, fn]) => [name, async (...args) => { await new Promise(setImmediate); return fn(...args); }]));
  try {
    const visit = ip => identify({ store: later, body: structuredClone(fixture), ip, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now });
    const [a, b, other] = await Promise.all([visit('203.0.113.7'), visit('203.0.113.9'), visit('198.51.100.7')]);
    assert.deepEqual([a.event.method, b.event.method], ['new', 'fuzzy']);
    assert.equal(b.event.visitorId, a.event.visitorId);
    assert.equal(other.event.method, 'new', 'another network: not a candidate');
    await assert.rejects(identify({ store: later, body: null, ip: '203.0.113.7', tokenSecret: secret }), TypeError);
    assert.equal((await visit('203.0.113.7')).event.method, 'fuzzy', 'a failed call does not block its prefix');
  } finally { lite.close(); }
});

test('fuzzy-token ancestry stays unverified, while ordinary tokens stay verified', async () => {
  const store = openStore(':memory:');
  try {
    const run = options => identify({ store, body: structuredClone(fixture), ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + (options.t ?? 0), ...options });
    const first = await run({});
    const fuzzy = await run({ t: 1 });
    assert.equal(fuzzy.event.method, 'fuzzy');
    assert.equal(fuzzy.event.verified, false);
    assert.equal(verifyToken(fuzzy.visitorToken, secret), first.event.visitorId + '.f');
    const later = await run({ t: 2, ip: '198.51.100.7', cookieToken: fuzzy.visitorToken });
    assert.deepEqual([later.event.method, later.event.visitorId, later.event.confidence.score, later.event.verified], ['stored', first.event.visitorId, 1, false]);
    assert.equal(verifyToken(later.visitorToken, secret), first.event.visitorId + '.f');
    const original = await run({ t: 3, cookieToken: first.visitorToken });
    assert.equal(original.event.verified, true);
    assert.equal(verifyToken(original.visitorToken, secret), first.event.visitorId);
    const cut = later.visitorToken.replace('.f.', '.');
    assert.equal(verifyToken(cut, secret), null);
    const ipv6 = await identify({ store, body: structuredClone(fixture), ip: '2001:db8:1:2::1', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7) Mobile', tokenSecret: secret, now: now + 4 });
    const ipv6Again = await identify({ store, body: structuredClone(fixture), ip: '2001:db8:1:2::9', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7) Mobile', tokenSecret: secret, now: now + 5 });
    assert.deepEqual([ipv6Again.event.method, ipv6Again.event.verified, ipv6Again.event.visitorId], ['fuzzy', false, ipv6.event.visitorId]);
  } finally { store.close(); }
});

test('the signed-in account finds a visitor on another network', async () => {
  const store = openStore(':memory:');
  try {
    const visit = (ip, linkedId, options = {}) => identify({ store, body: { ...structuredClone(fixture), linkedId }, ip, ja4: null, ipInfo: null, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + 1, matchLinkedId: true, ...options });
    const first = await visit('203.0.113.7', 'account');
    const found = await visit('198.51.100.7', 'account');
    assert.deepEqual([found.event.visitorId, found.event.method, found.event.verified], [first.event.visitorId, 'fuzzy', false]);
    const noOption = await identify({ store, body: { ...structuredClone(fixture), linkedId: 'account' }, ip: '192.0.2.7', ja4: null, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + 2 });
    assert.notEqual(noOption.event.visitorId, first.event.visitorId);
    const otherAccount = await visit('192.0.3.7', 'other');
    assert.notEqual(otherAccount.event.visitorId, first.event.visitorId);
    const changed = structuredClone(fixture); changed.components.deviceMemory.value++;
    const otherDevice = await identify({ store, body: { ...changed, linkedId: 'account' }, ip: '192.0.4.7', ja4: null, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + 3, matchLinkedId: true });
    assert.notEqual(otherDevice.event.visitorId, first.event.visitorId);

    for (const count of [10, 11]) {
      const account = 'crowded-' + count;
      let existing;
      for (let i = 0; i < count; i++) {
        existing = await identify({ store, body: { ...structuredClone(fixture), linkedId: account }, ip: `10.${count}.${i}.7`, ja4: null, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + 100 + count * 20 + i, matchLinkedId: false });
      }
      const result = await identify({ store, body: { ...structuredClone(fixture), linkedId: account }, ip: `172.16.${count}.7`, ja4: null, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + 500 + count, matchLinkedId: true });
      if (count === 10) assert.equal(result.event.visitorId, existing.event.visitorId);
      else assert.notEqual(result.event.visitorId, existing.event.visitorId);
    }
  } finally { store.close(); }
});

test('known stored visitor skips a waiting identify lock', async () => {
  const base = openStore(':memory:');
  const first = await identify({ store: base, body: { components: {} }, tokenSecret: secret, now });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let locked = 0, reads = 0;
  const store = {
    ...base,
    visitor(id) { reads++; return base.visitor(id); },
    locked(key, fn) { locked++; return gate.then(() => fn(store)); },
  };
  try {
    const waiting = identify({ store, body: { components: {} }, tokenSecret: secret, now: now + 1 });
    const known = await identify({ store, body: { components: {}, stored: [first.visitorToken] }, tokenSecret: secret, now: now + 2 });
    assert.equal(known.event.method, 'stored');
    assert.equal(reads, 1);
    assert.equal(locked, 1);
    release();
    await waiting;
  } finally { release(); base.close(); }
});

test('identify resolves after its event is committed', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'visitorprint-identify-'));
  const file = path.join(dir, 'events.sqlite');
  const store = openStore(file);
  const reader = new DatabaseSync(file);
  try {
    const result = await identify({ store, body: structuredClone(fixture), ip: '203.0.113.7', tokenSecret: secret, now });
    assert.deepEqual(JSON.parse(reader.prepare('SELECT data FROM events WHERE request_id = ?').get(result.event.requestId).data), result.event);
  } finally { store.close(); reader.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('identify stores, reuses, matches and validates visitors', async () => {
  const store = openStore(':memory:');
  try {
    const firstBody = structuredClone(fixture);
    const first = await identify({ store, body: firstBody, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', tokenSecret: secret, now });
    assert.equal(first.event.method, 'new');
    assert.match(first.event.visitorId, /^[0-9a-f]{20}$/);
    assert.match(first.event.requestId, /^1700000000000\.[A-Za-z0-9_-]{8}$/);
    assert.deepEqual(first.event.confidence, { score: 1 });
    assert.equal(first.event.verified, true);
    assert.deepEqual(store.getEvent(first.event.requestId), first.event);
    const stored = await identify({ store, body: { components: {}, stored: [first.visitorToken] }, ip: '198.51.100.2', tokenSecret: secret, now: now + 1 });
    assert.equal(stored.event.method, 'stored');
    assert.equal(stored.event.visitorId, first.event.visitorId);
    const body = structuredClone(fixture);
    body.components.timezone.value = 'Europe/Paris';
    body.components.languages.value = [['fr-FR']];
    const fuzzy = await identify({ store, body, ip: '203.0.113.8', userAgent: 'Mozilla/5.0 Edge', ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', tokenSecret: secret, now: now + 2 });
    assert.equal(fuzzy.event.method, 'fuzzy');
    assert.equal(fuzzy.event.visitorId, first.event.visitorId);
    assert.equal(fuzzy.event.verified, false);
    assert.ok(fuzzy.event.confidence.score >= 0.85 && fuzzy.event.confidence.score < 1);
    for (const body of [null, [], {}, { components: [] }]) await assert.rejects(identify({ store, body, tokenSecret: secret }), { name: 'TypeError', message: 'invalid body' });
    const minimal = await identify({ store, body: { components: { timezone: { value: 'UTC' } }, tag: { a: 1 } }, tokenSecret: secret, now: now + 3 });
    assert.equal(minimal.event.method, 'new');
    assert.equal(minimal.event.bot.result, 'unknown');
    assert.deepEqual(minimal.event.tampering, { result: true, reasons: ['botd_missing'] });
    assert.deepEqual(minimal.event.tag, { a: 1 });
    assert.ok(Object.keys(minimal.event.signals).length < MIN_SIGNALS);
    const low1 = await identify({ store, body: { components: {} }, tokenSecret: secret, now: now + 4 });
    const low2 = await identify({ store, body: { components: {} }, tokenSecret: secret, now: now + 5 });
    assert.equal(low1.event.method, 'new');
    assert.notEqual(low1.event.visitorId, low2.event.visitorId);
    const bounds = await identify({ store, body: { components: {}, url: 'u'.repeat(3000), linkedId: 'l'.repeat(300), tag: [] }, tokenSecret: secret, now: now + 6 });
    assert.equal(bounds.event.url.length, 2048);
    assert.equal(bounds.event.linkedId.length, 256);
    assert.equal(bounds.event.tag, null);
    // 100 levels are kept, 101 are not: some 3,000 made JSON.stringify of the whole event overflow the stack.
    const nested = levels => { let tag = {}; for (let i = 1; i < levels; i++) tag = { a: tag }; return tag; };
    for (const [levels, kept] of [[100, true], [101, false], [2500, false]]) {
      const tag = nested(levels);
      const deep = await identify({ store, body: { components: {}, tag }, tokenSecret: secret, now: now + 6 });
      assert.deepEqual(deep.event.tag, kept ? tag : null, levels + ' levels');
    }
    assert.equal(bounds.event.ip, null);
    assert.equal(bounds.event.ja4, null);
    assert.equal(bounds.event.userAgent, null);
    const unknown = await identify({ store, body: { components: {}, stored: ['forged', signToken('missing', secret)] }, tokenSecret: secret, now: now + 7 });
    assert.equal(unknown.event.method, 'new');
  } finally { store.close(); }
});

test('retention-safe visitor lookup, timestamps, secret rotation and URL privacy', async () => {
  const store = openStore(':memory:');
  try {
    const first = await identify({ store, body: { components: {}, url: 'https://a.example/p?token=1#f' }, tokenSecret: 'old', now });
    assert.equal(first.event.firstSeenAt, null);
    assert.equal(first.event.lastSeenAt, null);
    await store.deleteBefore(now + 1, 0);
    const returned = await identify({ store, body: { components: {}, url: 'https://a.example/p#a?b' }, cookieToken: first.visitorToken, tokenSecret: 'new', oldTokenSecret: 'old', now: now + 1 });
    assert.equal(returned.event.visitorId, first.event.visitorId);
    assert.equal(returned.event.method, 'stored');
    assert.equal(returned.event.firstSeenAt, now);
    assert.equal(returned.event.lastSeenAt, now);
    assert.equal(returned.event.url, 'https://a.example/p');
    assert.equal(verifyToken(returned.visitorToken, 'new'), first.event.visitorId);
    assert.equal((await identify({ store, body: { components: {}, stored: [first.visitorToken] }, tokenSecret: 'new', now: now + 2 })).event.method, 'new');
    const full = await identify({ store, body: { components: {}, url: 'https://a.example/p?token=1#f' }, tokenSecret: 'new', fullUrl: true, now: now + 3 });
    assert.equal(full.event.url, 'https://a.example/p?token=1#f');
  } finally { store.close(); }
});

test('objects where the browser sends text or a number are ignored, not an error', async () => {
  const store = openStore(':memory:');
  try {
    const odd = { toString: 1, valueOf: 1 }; // throws when turned into text or a number
    for (const userAgent of ['Mozilla/5.0 (Macintosh)', 'Mozilla/5.0 (Linux; Android 16) Mobile']) for (const [name, value] of [['webGlBasics', { renderer: odd }], ['webGlBasics', { rendererUnmasked: odd }], ['platform', odd], ['userAgentData', { platformVersion: odd }], ['touchSupport', { maxTouchPoints: odd }]]) {
      const body = structuredClone(fixture);
      delete body.stored;
      body.components[name] = { value };
      const { event } = await identify({ store, body, ip: '203.0.113.7', userAgent, tokenSecret: secret, now });
      assert.deepEqual([event.visitorFound !== undefined, event.virtualMachine], [true, { result: false }], name);
    }
    const { event } = await identify({ store, body: { ...structuredClone(fixture), checks: { canvasNoise: odd } }, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now });
    assert.equal(event.privacySettings, null);
  } finally { store.close(); }
});

test('smart signals: virtual machine, developer tools, privacy settings, anti-detect, IP lists and the suspect score', async () => {
  const store = openStore(':memory:');
  try {
    const run = (body, o = {}) => identify({ store, body, ip: '203.0.113.7', userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now, ...o });
    const plain = await run(structuredClone(fixture));
    // The fixture: a headless Edge (bot 7) on an NVIDIA GPU, sent without checks (an older agent): nothing else can tell.
    assert.deepEqual([plain.event.virtualMachine, plain.event.developerTools, plain.event.privacySettings, plain.event.antiDetectBrowser], [{ result: false }, null, null, null]);
    assert.deepEqual([plain.event.tor, plain.event.proxy, plain.event.ipBlocklist], [null, null, null]);
    assert.deepEqual(plain.event.suspectScore, { result: 7 });

    const body = structuredClone(fixture);
    body.components.webGlBasics.value.rendererUnmasked = 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)';
    body.checks = { devtoolsMs: 3.2, canvasNoise: 165, overridden: ['Navigator.hardwareConcurrency', 42, 'x'.repeat(65), 'HTMLCanvasElement.toDataURL'] };
    const ipInfo = { asn: 1, country: 'VN', anonymous: ['tor_exit_node', 'public_proxy'], relay: null, blocklist: ['attack_source'] };
    const flagged = await run(body, { ipInfo });
    assert.deepEqual(flagged.event.virtualMachine, { result: true });
    assert.deepEqual(flagged.event.developerTools, { result: true });
    assert.deepEqual(flagged.event.privacySettings, { result: true });
    assert.deepEqual(flagged.event.antiDetectBrowser, { result: true, apis: ['Navigator.hardwareConcurrency', 'HTMLCanvasElement.toDataURL'] });
    assert.deepEqual(flagged.event.tor, { result: true });
    assert.deepEqual(flagged.event.proxy, { result: true, details: { proxyType: 'data_center' } });
    assert.deepEqual(flagged.event.ipBlocklist, { result: true, details: { emailSpam: false, attackSource: true } });
    // bot 7, anti-detect 8, VM 14, devtools 8, privacy 6, attack source 13, tor 14, data center proxy 14
    assert.deepEqual(flagged.event.suspectScore, { result: 84 });
    assert.deepEqual(flagged.event.tampering, plain.event.tampering, 'tampering reasons are unchanged');
    const others = ({ webGlBasics, gpu, gpuKind, canvas, ...signals }) => signals;
    assert.deepEqual(others(flagged.event.signals), others(plain.event.signals), 'checks change no signal but the canvas');

    const quiet = await run({ ...structuredClone(fixture), checks: { devtoolsMs: 0, canvasNoise: 0, overridden: [] } }, { ipInfo: { anonymous: ['residential_proxy'] } });
    assert.deepEqual([quiet.event.developerTools, quiet.event.privacySettings, quiet.event.antiDetectBrowser, quiet.event.proxy], [{ result: false }, { result: false }, { result: false, apis: [] }, { result: true, details: { proxyType: 'residential' } }]);
    assert.deepEqual(quiet.event.suspectScore, { result: 13 });
    for (const checks of [null, 'x', [], { devtoolsMs: 'slow', canvasNoise: -1, overridden: 'all' }]) {
      const { event } = await run({ ...structuredClone(fixture), checks });
      assert.deepEqual([event.developerTools, event.privacySettings, event.antiDetectBrowser], [null, null, null], JSON.stringify(checks));
    }
    // Input counts are kept as sent and add nothing to the score; one missing, negative or fractional count drops them all.
    const input = { moves: 41, clicks: 2, keys: 9, touches: 0, synthetic: 3 };
    const typed = await run({ ...structuredClone(fixture), checks: { input: { ...input, key: 'a' } } });
    assert.deepEqual(typed.event.behavior, input);
    assert.deepEqual(typed.event.suspectScore, plain.event.suspectScore);
    assert.equal(plain.event.behavior, null);
    for (const bad of [{ ...input, keys: -1 }, { ...input, clicks: 1.5 }, { moves: 1 }, 'many']) {
      assert.equal((await run({ ...structuredClone(fixture), checks: { input: bad } })).event.behavior, null, JSON.stringify(bad));
    }
  } finally { store.close(); }
});

test('velocity and high activity', async () => {
  const store = openStore(':memory:');
  try {
    const run = (o = {}) => identify({ store, body: { ...structuredClone(fixture), linkedId: o.linkedId }, ip: '203.0.113.7', userAgent: fixture.botd.userAgent.value, tokenSecret: secret, highActivity: 3, ...o });
    const first = await run({ now });
    assert.deepEqual(first.event.velocity, {
      distinctIp: { intervals: { '5m': 1, '1h': 1, '24h': 1 } }, distinctLinkedId: {}, distinctCountry: {}, events: { intervals: { '5m': 1, '1h': 1, '24h': 1 } },
      ipEvents: { intervals: { '5m': 1, '1h': 1, '24h': 1 } }, distinctIpByLinkedId: {}, distinctVisitorIdByLinkedId: {},
    });
    assert.deepEqual(first.event.highActivity, { result: false });
    const cookieToken = first.visitorToken;
    await run({ now: now + 1000, cookieToken, ip: '198.51.100.1', ipInfo: { country: 'SE' }, linkedId: 'user-1' });
    await run({ now: now + 600000, cookieToken, linkedId: 'user-2' });
    const fourth = await run({ now: now + 601000, cookieToken, ipInfo: { country: 'VN' }, linkedId: 'user-1' });
    assert.deepEqual(fourth.event.velocity, {
      distinctIp: { intervals: { '5m': 1, '1h': 2, '24h': 2 } }, distinctLinkedId: { intervals: { '5m': 2, '1h': 2, '24h': 2 } },
      distinctCountry: { intervals: { '5m': 1, '1h': 2, '24h': 2 } }, events: { intervals: { '5m': 2, '1h': 4, '24h': 4 } },
      ipEvents: { intervals: { '5m': 2, '1h': 3, '24h': 3 } }, distinctIpByLinkedId: { intervals: { '5m': 1, '1h': 2, '24h': 2 } },
      distinctVisitorIdByLinkedId: { intervals: { '5m': 1, '1h': 1, '24h': 1 } },
    });
    assert.deepEqual(fourth.event.highActivity, { result: true, dailyRequests: 4 });
    assert.equal(fourth.event.suspectScore.result, 7 + 6, 'bot and high activity');
    const off = await run({ now: now + 602000, cookieToken, highActivity: 0 });
    assert.equal(off.event.highActivity, null);
    const nextDay = await run({ now: now + 2 * 86400000, cookieToken });
    assert.deepEqual(nextDay.event.velocity.events, { intervals: { '5m': 1, '1h': 1, '24h': 1 } }, 'older than a day: not counted');
    // Past VELOCITY_LIMIT earlier events the day is not counted: no 24h, and highActivity takes it as VELOCITY_LIMIT + 1.
    const busy = { ...store, velocity: o => ({ ...store.velocity({ ...o, limit: 1 }), visitor: { ...store.velocity({ ...o, limit: 1 }).visitor, earlier: VELOCITY_LIMIT } }) };
    const capped = await run({ store: busy, now: now + 2 * 86400000 + 1000, cookieToken, highActivity: 5000 });
    assert.deepEqual(capped.event.velocity.events, { intervals: { '5m': 2, '1h': 2 } });
    assert.deepEqual(capped.event.highActivity, { result: true, dailyRequests: VELOCITY_LIMIT + 1 });
  } finally { store.close(); }
});
test('apps: a device ID finds the visitor after a reinstall, and units of one model stay apart', async () => {
  const store = openStore(':memory:');
  try {
    // An app's body: no BotD, few components; the same model on one network sends the same ones.
    const app = (device, o = {}) => identify({ store, body: { components: structuredClone(fixture.components), device, ...o.body }, ip: '203.0.113.7', userAgent: 'okhttp/4.12.0', tokenSecret: secret, now: now + (o.t ?? 0), cookieToken: o.token ?? null });
    const drm = 'a3f1c2d4e5b6978812345678abcdef0123456789abcdef0123456789abcdef01';
    const first = await app({ mediaDrmId: drm, androidId: '9e1b2c3d4f5a6b7c' });
    assert.equal(first.event.method, 'new');
    assert.equal(first.event.tampering.result, false, 'no BotD in an app is not tampering');
    assert.match(first.event.deviceKey, /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(first.event).includes(drm) && !JSON.stringify(first.event).includes('9e1b2c3d4f5a6b7c'), 'no raw ID kept');
    // After a factory reset (no token): a new Android ID, the same MediaDrm ID.
    const back = await app({ mediaDrmId: drm, androidId: '0000aaaa1111bbbb' }, { t: 1 });
    assert.deepEqual([back.event.method, back.event.visitorId, back.event.confidence.score], ['device', first.event.visitorId, 1]);
    assert.equal((await app({ mediaDrmId: drm }, { t: 2, token: first.visitorToken })).event.method, 'stored', 'the token comes first');
    // Another unit of the model on the same /24: every component equal, its own MediaDrm ID. Fuzzy matching would merge them.
    const twin = await app({ mediaDrmId: drm.replace('a3f1', 'b4e2') }, { t: 3 });
    assert.equal(twin.event.method, 'new');
    // Another app of the company on that phone, signed with the same key: its own MediaDrm ID (one per package), the same
    // Android ID (one per signing key). The Android ID finds the visitor, then its own MediaDrm ID does.
    const sibling = { mediaDrmId: drm.replace('a3f1', 'c5d3'), androidId: '0000aaaa1111bbbb' };
    const second = await app(sibling, { t: 3 });
    assert.deepEqual([second.event.method, second.event.visitorId], ['device', first.event.visitorId]);
    assert.match(second.event.androidKey, /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(second.event).includes('0000aaaa1111bbbb'), 'no raw Android ID kept');
    assert.equal((await app({ mediaDrmId: sibling.mediaDrmId }, { t: 3 })).event.visitorId, first.event.visitorId);
    // Signed with another key: another Android ID, another visitor. The MediaDrm ID comes before the Android ID.
    const other = await app({ mediaDrmId: drm.replace('a3f1', 'd6e4'), androidId: '7f6e5d4c3b2a1908' }, { t: 3 });
    assert.equal(other.event.method, 'new');
    assert.equal((await app({ mediaDrmId: drm.replace('a3f1', 'd6e4'), androidId: '0000aaaa1111bbbb' }, { t: 3 })).event.visitorId, other.event.visitorId);
    // No usable device ID: an all-zero UUID, an empty or too short value, another type.
    for (const device of [{ idfv: '00000000-0000-0000-0000-000000000000' }, { androidId: '' }, { mediaDrmId: 'abc' }, { mediaDrmId: 42 }, 'x', null]) {
      assert.equal(deviceKey(device, secret), null, JSON.stringify(device));
      assert.equal((await app(device, { t: 4 })).event.deviceKey, null);
    }
    // Kinds never collide, and another secret gives other keys.
    const idfv = 'E621E1F8-C36C-495A-93FC-0C247A3E6E5F';
    assert.notEqual(deviceKey({ idfv }, secret), deviceKey({ androidId: idfv }, secret));
    assert.notEqual(deviceKey({ idfv }, secret), deviceKey({ idfv }, 'other'));
    assert.equal(deviceKey({ androidId: 'x'.repeat(16), idfv }, secret), deviceKey({ idfv }, secret), 'an unusable ID falls through to the next');
    const phone = await app({ idfv }, { t: 5 });
    assert.equal(phone.event.androidKey, null);
    assert.equal((await app({ idfv }, { t: 6 })).event.visitorId, phone.event.visitorId);
    assert.equal(store.deviceVisitor(deviceKey({ idfv }, secret)), phone.event.visitorId);
    store.deleteVisitor(phone.event.visitorId);
    assert.equal((await app({ idfv }, { t: 7 })).event.method, 'new', 'a deleted visitor is not found by its device');
  } finally { store.close(); }
});

test('a token from a fuzzy match ties no device ID to the visitor', async () => {
  const store = openStore(':memory:');
  try {
    const run = (body, ip, t) => identify({ store, body, ip, userAgent: fixture.botd.userAgent.value, tokenSecret: secret, now: now + t });
    const device = { mediaDrmId: 'deadbeef12345678', androidId: 'feedface12345678' };
    const owner = await run(structuredClone(fixture), '203.0.113.7', 0);
    const copy = await run(structuredClone(fixture), '203.0.113.7', 1);
    assert.deepEqual([copy.event.method, copy.event.verified], ['fuzzy', false]);
    const bind = await run({ components: {}, device, stored: [copy.visitorToken] }, '198.51.100.7', 2);
    assert.deepEqual([bind.event.visitorId, bind.event.verified, bind.event.deviceKey, bind.event.androidKey], [owner.event.visitorId, false, null, null]);
    const alone = await run({ components: {}, device }, '198.51.100.7', 3);
    assert.equal(alone.event.method, 'new');
    assert.notEqual(alone.event.visitorId, owner.event.visitorId);
    // A trusted token still ties it.
    await run({ components: {}, device: { idfv: 'cafebabe12345678' }, stored: [owner.visitorToken] }, '198.51.100.7', 4);
    const back = await run({ components: {}, device: { idfv: 'cafebabe12345678' } }, '198.51.100.7', 5);
    assert.deepEqual([back.event.method, back.event.visitorId, back.event.verified], ['device', owner.event.visitorId, true]);
  } finally { store.close(); }
});

test('hardwareChangedAt: a stored ID arriving from another machine', async () => {
  const gpu = text => ({ webGlBasics: { ...fixture.components.webGlBasics.value, rendererUnmasked: text } });
  const otherGpu = gpu('ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)');
  const cases = [
    ['nothing changed', {}, false],
    ['more memory', { deviceMemory: 2 }, true],
    ['other CPU cores', { hardwareConcurrency: 2 }, true],
    ['other platform', { platform: 'MacIntel' }, true],
    ['other card', otherGpu, true],
    ['the processor graphics of the same PC', gpu('ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)'), false],
    ['software rendering', gpu('ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)'), false],
    ['CPU cores without memory (Firefox)', { deviceMemory: undefined, hardwareConcurrency: 2 }, false],
    ['update, monitor, trip and fonts', { canvas: 'n', audio: 1, screenResolution: [1, 2], timezone: 'Asia/Tokyo', languages: [['ja']], fonts: ['x'] }, false],
    ['an app sending no signals', null, false],
  ];
  for (const [name, change, changed] of cases) {
    const store = openStore(':memory:');
    try {
      const run = (values, t, cookieToken = null) => {
        const components = values ? structuredClone(fixture.components) : {};
        for (const [key, value] of Object.entries(values ?? {})) if (value === undefined) delete components[key]; else components[key] = { value };
        return identify({ store, body: { ...fixture, components }, ip: '203.0.113.7', userAgent: fixture.botd.userAgent.value, cookieToken, tokenSecret: secret, now: now + t });
      };
      const first = await run({}, 0);
      assert.equal(first.event.hardwareChangedAt, null, name);
      const second = await run(change, 1, first.visitorToken);
      assert.deepEqual([second.event.visitorId, second.event.verified, second.event.hardwareChangedAt], [first.event.visitorId, true, changed ? now + 1 : null], name);
      // The next visits from that machine still tell when it happened.
      assert.equal((await run(change, 2, first.visitorToken)).event.hardwareChangedAt, changed ? now + 1 : null, name);
      if (changed) assert.equal((await run({}, 3, first.visitorToken)).event.hardwareChangedAt, now + 3, name + ', and back');
    } finally { store.close(); }
  }
});

test('hardwareChangedAt: a fuzzy visit neither sets it nor becomes the hardware to compare with', async () => {
  const store = openStore(':memory:');
  try {
    const run = (cores, t, cookieToken = null) => {
      const body = structuredClone(fixture); delete body.components.deviceMemory; body.components.platform.value = cores;
      return identify({ store, body, ip: '203.0.113.7', userAgent: fixture.botd.userAgent.value, cookieToken, tokenSecret: secret, now: now + t });
    };
    const owner = await run('Win32', 0);
    const alike = await run('Win64', 1);
    assert.deepEqual([alike.event.method, alike.event.visitorId, alike.event.hardwareChangedAt], ['fuzzy', owner.event.visitorId, null]);
    assert.equal((await run('Win32', 2, owner.visitorToken)).event.hardwareChangedAt, null);
  } finally { store.close(); }
});
