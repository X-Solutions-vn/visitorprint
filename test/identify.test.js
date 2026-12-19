import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openStore } from '../src/store.js';
import { MIN_SIGNALS, ipPrefix, signToken, verifyToken, detectBot, checkTampering, identify } from '../src/identify.js';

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
});

test('fuzzy match compares the last 3 visits of a candidate, not only the latest', () => {
  const store = openStore(':memory:');
  try {
    const visit = (change, t) => {
      const body = structuredClone(fixture);
      change(body.components);
      return identify({ store, body, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now: now + t }).event;
    };
    const first = visit(() => {}, 0);
    const travelled = visit(c => { c.timezone.value = 'Asia/Tokyo'; c.languages.value = [['ja-JP']]; c.dateTimeLocale.value = 'ja-JP'; }, 1);
    assert.equal(travelled.visitorId, first.visitorId);
    // Back home in a private window that hides fonts: 0.84 against the latest (Tokyo) visit, 0.92 against the first one.
    const privateWindow = visit(c => { c.fonts.value = []; }, 2);
    assert.equal(privateWindow.method, 'fuzzy');
    assert.equal(privateWindow.visitorId, first.visitorId);
  } finally { store.close(); }
});

test('a candidate from the same /24 needs 0.85, one sharing only the ASN or JA4 needs 0.95', () => {
  const store = openStore(':memory:');
  try {
    const visit = (ip, change = () => {}) => {
      const body = structuredClone(fixture);
      change(body.components);
      return identify({ store, body, ip, ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', ipInfo: { asn: 64500 }, userAgent: 'Mozilla/5.0 Edge', tokenSecret: secret, now }).event;
    };
    const home = visit('203.0.113.7');
    const away = visit('198.51.100.7', c => { c.fonts.value = []; }); // private window hiding fonts: about 0.93
    assert.equal(away.method, 'new');
    assert.notEqual(away.visitorId, home.visitorId);
    const travelled = c => { c.timezone.value = 'Asia/Tokyo'; c.languages.value = [['ja-JP']]; c.dateTimeLocale.value = 'ja-JP'; }; // about 0.92
    assert.equal(visit('203.0.113.8', travelled).visitorId, home.visitorId);
    // The best score that passes its bar wins: an identical visitor sharing the JA4 beats the 0.93 one on this /24.
    assert.equal(visit('198.51.100.8').visitorId, home.visitorId);
  } finally { store.close(); }
});

test('identify stores, reuses, matches and validates visitors', () => {
  const store = openStore(':memory:');
  try {
    const firstBody = structuredClone(fixture);
    const first = identify({ store, body: firstBody, ip: '203.0.113.7', userAgent: 'Mozilla/5.0 Edge', ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', tokenSecret: secret, now });
    assert.equal(first.event.method, 'new');
    assert.match(first.event.visitorId, /^[0-9a-f]{20}$/);
    assert.match(first.event.requestId, /^1700000000000\.[A-Za-z0-9_-]{8}$/);
    assert.deepEqual(first.event.confidence, { score: 1 });
    assert.deepEqual(store.getEvent(first.event.requestId), first.event);
    const stored = identify({ store, body: { components: {}, stored: [first.visitorToken] }, ip: '198.51.100.2', tokenSecret: secret, now: now + 1 });
    assert.equal(stored.event.method, 'stored');
    assert.equal(stored.event.visitorId, first.event.visitorId);
    const body = structuredClone(fixture);
    body.components.timezone.value = 'Europe/Paris';
    body.components.languages.value = [['fr-FR']];
    const fuzzy = identify({ store, body, ip: '203.0.113.8', userAgent: 'Mozilla/5.0 Edge', ja4: 't13d1516h2_8daaf6152771_cca3cc876f32', tokenSecret: secret, now: now + 2 });
    assert.equal(fuzzy.event.method, 'fuzzy');
    assert.equal(fuzzy.event.visitorId, first.event.visitorId);
    assert.ok(fuzzy.event.confidence.score >= 0.85 && fuzzy.event.confidence.score < 1);
    for (const body of [null, [], {}, { components: [] }]) assert.throws(() => identify({ store, body, tokenSecret: secret }), { name: 'TypeError', message: 'invalid body' });
    const minimal = identify({ store, body: { components: { timezone: { value: 'UTC' } }, tag: { a: 1 } }, tokenSecret: secret, now: now + 3 });
    assert.equal(minimal.event.method, 'new');
    assert.equal(minimal.event.bot.result, 'unknown');
    assert.deepEqual(minimal.event.tampering, { result: true, reasons: ['botd_missing'] });
    assert.deepEqual(minimal.event.tag, { a: 1 });
    assert.ok(Object.keys(minimal.event.signals).length < MIN_SIGNALS);
    const low1 = identify({ store, body: { components: {} }, tokenSecret: secret, now: now + 4 });
    const low2 = identify({ store, body: { components: {} }, tokenSecret: secret, now: now + 5 });
    assert.equal(low1.event.method, 'new');
    assert.notEqual(low1.event.visitorId, low2.event.visitorId);
    const bounds = identify({ store, body: { components: {}, url: 'u'.repeat(3000), linkedId: 'l'.repeat(300), tag: [] }, tokenSecret: secret, now: now + 6 });
    assert.equal(bounds.event.url.length, 2048);
    assert.equal(bounds.event.linkedId.length, 256);
    assert.equal(bounds.event.tag, null);
    assert.equal(bounds.event.ip, null);
    assert.equal(bounds.event.ja4, null);
    assert.equal(bounds.event.userAgent, null);
    const unknown = identify({ store, body: { components: {}, stored: ['forged', signToken('missing', secret)] }, tokenSecret: secret, now: now + 7 });
    assert.equal(unknown.event.method, 'new');
  } finally { store.close(); }
});
