import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { connect as tlsConnect } from 'node:tls';
import { request, createServer as createHttpServer } from 'node:http';
import { request as httpsRequest, createServer as createHttpsServer } from 'node:https';
import { connect } from 'node:net';
import { createHmac, randomBytes } from 'node:crypto';
import { brotliDecompressSync, gunzipSync } from 'node:zlib';
import { openStore } from '../src/store.js';
import { createServer, rateLimiter } from '../src/server.js';
import { unseal } from '../src/seal.js';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const cert = readFileSync(new URL('./fixtures/test-cert.pem', import.meta.url));
const key = readFileSync(new URL('./fixtures/test-key.pem', import.meta.url));
const secret = 'test-secret';
const apiKey = 'test-api-key';
const sealKey = randomBytes(32).toString('base64');

function call(url, { method = 'GET', headers = {}, data, secure = false } = {}) {
  if (data !== undefined) headers = { 'content-type': 'application/json', ...headers };
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const send = secure ? httpsRequest : request;
    const req = send(target, { method, headers, agent: false, ...(secure ? { ca: cert, servername: 'localhost' } : {}) }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => { const raw = Buffer.concat(chunks); resolve({ status: res.statusCode, headers: res.headers, body: raw.toString('utf8'), raw }); });
    });
    req.on('error', reject);
    if (data !== undefined) req.write(data);
    req.end();
  });
}

function start(app) { return app.listen(0, '127.0.0.1'); }

test('HTTP identify, cookie, API, validation, static files and proxy headers', async t => {
  const store = openStore(':memory:');
  let webhookEvent;
  const receiver = createHttpServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => { webhookEvent = { body: Buffer.concat(chunks).toString(), signature: req.headers['fpjs-event-signature'] }; res.end('ok'); });
  });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  const receiverUrl = 'http://127.0.0.1:' + receiver.address().port;
  const app = createServer({ store, tokenSecret: secret, apiKey, sealKey, webhook: { url: receiverUrl, secret: 'hook-secret' }, trustProxy: true, ja4Header: 'x-ja4' });
  const { url } = await start(app);
  t.after(async () => { await app.close(); await new Promise(resolve => receiver.close(resolve)); store.close(); });

  const body = JSON.stringify(fixture);
  const identified = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value, 'x-forwarded-for': '198.51.100.23, 10.0.0.1', 'x-ja4': 't13d1516h2_8daaf6152771_cca3cc876f32' }, data: body });
  assert.equal(identified.status, 200);
  const result = JSON.parse(identified.body);
  const event = store.getEvent(result.requestId);
  assert.equal(event.ip, '198.51.100.23');
  assert.equal(event.ipPrefix, '198.51.100');
  assert.deepEqual(event.tampering.reasons, []);
  assert.deepEqual(unseal(result.sealedResult, sealKey), event);
  assert.match(identified.headers['set-cookie'][0], /HttpOnly; SameSite=Lax/);
  const repeated = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', cookie: identified.headers['set-cookie'][0].split(';')[0] }, data: body });
  assert.equal(JSON.parse(repeated.body).visitorId, result.visitorId);
  assert.equal(JSON.parse(repeated.body).visitorFound, true);
  for (let i = 0; i < 100 && !webhookEvent; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.ok(webhookEvent);
  assert.deepEqual(JSON.parse(webhookEvent.body), event);
  assert.equal(webhookEvent.signature, 'v1=' + createHmac('sha256', 'hook-secret').update(webhookEvent.body).digest('hex'));

  assert.deepEqual(JSON.parse((await call(url + '/visitors/unknown', { headers: { 'auth-api-key': apiKey } })).body), { visitorId: 'unknown', visits: [] });
  assert.equal((await call(url + '/events/' + result.requestId)).status, 403);
  assert.deepEqual(JSON.parse((await call(url + '/events/' + result.requestId, { headers: { 'auth-api-key': apiKey } })).body), event);
  assert.equal((await call(url + '/events/missing', { headers: { 'auth-api-key': apiKey } })).status, 404);
  assert.deepEqual(JSON.parse((await call(url + '/identify')).body), { error: 'not_found' });
  assert.deepEqual(JSON.parse((await call(url + '/identify', { method: 'POST', data: '{' })).body), { error: 'invalid_json' });
  assert.deepEqual(JSON.parse((await call(url + '/identify', { method: 'POST', data: '{}' })).body), { error: 'invalid_body' });
  assert.equal((await call(url + '/identify', { method: 'POST', data: ' '.repeat(262145) })).status, 413);
  for (const route of ['/fp.esm.js', '/botd.esm.js']) {
    const response = await call(url + route);
    assert.equal(response.status, 200);
    assert.match(response.headers['content-type'], /^text\/javascript/);
  }
  const frame = await call(url + '/frame.html');
  assert.equal(frame.status, 200);
  assert.match(frame.headers['content-type'], /^text\/html/);
  assert.match(frame.body, /hasStorageAccess\(\)[\s\S]*visitorprintStorageAccess/);
});

test('identify takes only JSON: a form on another site cannot give a visitor its own token', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, rateLimit: 10 });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const post = (type, data) => call(url + '/identify', { method: 'POST', headers: { 'content-type': type }, data });
  const { token } = JSON.parse((await post('application/json', '{"components":{}}')).body);
  const planted = JSON.stringify({ components: {}, stored: [token] });
  for (const type of ['text/plain', 'text/plain; x=application/json', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'application/jsonp', '']) {
    const answer = await post(type, planted);
    assert.deepEqual([answer.status, answer.body, answer.headers['set-cookie']], [415, '{"error":"unsupported_media_type"}', undefined], type);
  }
  assert.equal((await fetch(url + '/identify', { method: 'POST', body: Buffer.from(planted) })).status, 415, 'no content type');
  for (const type of ['application/json; charset=utf-8', 'Application/JSON ;charset=utf-8']) assert.equal((await post(type, planted)).status, 200, type);
  assert.equal((await post('text/plain', planted)).status, 429, 'refused calls count for the rate limit');
});

test('matchLinkedId is off by default', async t => {
  const run = async enabled => {
    const store = openStore(':memory:');
    const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1, ...(enabled && { matchLinkedId: true }) });
    const { url } = await start(app);
    try {
      const post = ip => call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip }, data: JSON.stringify({ ...structuredClone(fixture), linkedId: 'account' }) }).then(r => JSON.parse(r.body).visitorId);
      const first = await post('203.0.113.7'), second = await post('198.51.100.7');
      return [first, second];
    } finally { await app.close(); store.close(); }
  };
  const defaults = await run(false), enabled = await run(true);
  assert.notEqual(defaults[0], defaults[1]);
  assert.equal(enabled[0], enabled[1]);
});

test('TLS captures ClientHello JA4 and rejects junk without affecting later requests', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, tls: { key, cert } });
  const { url, port } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  for (const bytes of [Buffer.from('GET / HTTP/1.0\r\n\r\n'), Buffer.from([0x16, 3, 1, 0, 20, 1]), Buffer.alloc(0)]) {
    await new Promise(resolve => {
      const socket = connect(port, '127.0.0.1', () => { if (bytes.length) socket.write(bytes); socket.end(); });
      socket.on('error', () => {});
      socket.on('close', resolve);
    });
  }
  const response = await call(url + '/identify', { method: 'POST', secure: true, headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value }, data: JSON.stringify(fixture) });
  assert.equal(response.status, 200);
  const result = JSON.parse(response.body);
  const event = store.getEvent(result.requestId);
  assert.match(event.ja4, /^t13d\d{4}00_[0-9a-f]{12}_[0-9a-f]{12}$/);
  assert.deepEqual(event.tampering.reasons, ['tls_ua_mismatch']);
  assert.equal(event.ip, '127.0.0.1');
  assert.match(response.headers['set-cookie'][0], /; Secure/);
});

test('JA4 only from the header named in ja4Header; behind a proxy without one, no header is read', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1, ja4Header: 'CF-JA4' });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const ja4s = [];
  for (const headers of [{ 'cf-ja4': 't13d1516h2_8daaf6152771_cca3cc876f32' }, { 'x-ja4': 't13d1516h2_8daaf6152771_cca3cc876f32' }]) {
    const res = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.23', ...headers }, data: JSON.stringify(fixture) });
    ja4s.push(store.getEvent(JSON.parse(res.body).requestId).ja4);
  }
  assert.deepEqual(ja4s, ['t13d1516h2_8daaf6152771_cca3cc876f32', null]);
  // Through a real Cloudflare quick tunnel a client's own x-ja4 and cf-ja4 reached the server unchanged.
  const plain = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1 });
  const { url: plainUrl } = await start(plain);
  t.after(() => plain.close());
  const res = await call(plainUrl + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.23', 'x-ja4': 't13d1516h2_8daaf6152771_cca3cc876f32', 'cf-ja4': 't13d1516h2_8daaf6152771_cca3cc876f32' }, data: JSON.stringify(fixture) });
  assert.equal(store.getEvent(JSON.parse(res.body).requestId).ja4, null);
});

test('Server API: update an event, search events, delete a visitor', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1 });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const auth = { 'auth-api-key': apiKey };
  const api = async (path, method = 'GET', data) => {
    const res = await call(url + path, { method, headers: { ...auth, 'content-type': 'application/json' }, data: data === undefined ? undefined : typeof data === 'string' ? data : JSON.stringify(data) });
    return { status: res.status, json: JSON.parse(res.body) };
  };
  const identifyFrom = async (ip, extra = {}, headers = {}) => {
    const res = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value, 'x-forwarded-for': ip, ...headers }, data: JSON.stringify({ ...fixture, ...extra }) });
    return { ...JSON.parse(res.body), cookie: res.headers['set-cookie']?.[0].split(';')[0] };
  };
  const a = await identifyFrom('198.51.100.7', { linkedId: 'order-1' });
  const b = await identifyFrom('203.0.113.9', { checks: { devtoolsMs: 0, canvasNoise: 0, overridden: ['Navigator.platform'] } });
  const c = await identifyFrom('2001:db8::5');

  // PUT /events/:id
  for (const [method, path] of [['PUT', '/events/' + a.requestId], ['DELETE', '/visitors/' + a.visitorId], ['GET', '/events/search?limit=1']])
    assert.equal((await call(url + path, { method, data: '{}' })).status, 403, method + ' ' + path);
  assert.deepEqual(await api('/events/' + a.requestId, 'PUT', { linkedId: 'order-2', tag: { note: 'chargeback' }, suspect: true }), { status: 200, json: {} });
  const updated = store.getEvent(a.requestId);
  assert.deepEqual([updated.linkedId, updated.tag, updated.suspect], ['order-2', { note: 'chargeback' }, true]);
  const deepTag = '{"tag":{"a":' + '['.repeat(5000) + ']'.repeat(5000) + '}}';
  for (const bad of ['{', '[]', '{}', { linkedId: 5 }, { suspect: 'yes' }, { tag: [1] }, { other: 1 }, { linkedId: 'x'.repeat(257) }, deepTag])
    assert.deepEqual(await api('/events/' + a.requestId, 'PUT', bad), { status: 400, json: { error: 'invalid_request', message: 'request body is not valid' } }, JSON.stringify(bad));
  assert.deepEqual(await api('/events/missing', 'PUT', { suspect: true }), { status: 404, json: { error: 'not_found' } });
  store.saveEvent({ ...store.getEvent(c.requestId), requestId: 'old', timestamp: Date.now() - 11 * 86400000 });
  assert.equal((await api('/events/old', 'PUT', { suspect: true })).status, 404, 'older than 10 days');
  assert.equal((await call(url + '/events/' + a.requestId, { method: 'PUT', headers: auth, data: JSON.stringify({ tag: { x: 'y'.repeat(40000) } }) })).status, 413);

  // GET /events/search
  const ids = r => r.json.events.map(e => e.requestId);
  assert.deepEqual(ids(await api('/events/search?limit=10')), [c.requestId, b.requestId, a.requestId], 'last 7 days, newest first');
  assert.deepEqual(ids(await api('/events/search?limit=10&start=0')), [c.requestId, b.requestId, a.requestId, 'old']);
  assert.deepEqual(ids(await api('/events/search?limit=10&reverse=true')), [a.requestId, b.requestId, c.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&visitor_id=' + a.visitorId + '&linked_id=order-2')), [a.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&suspect=true')), [a.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&suspect=false')), [], 'events never marked are left out');
  assert.deepEqual(ids(await api('/events/search?limit=10&anti_detect_browser=true')), [b.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&developer_tools=false')), [b.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&bot=bad&min_suspect_score=15')), [b.requestId], 'bot 7 + anti-detect 8');
  assert.deepEqual(ids(await api('/events/search?limit=10&ip_address=203.0.113.0/24')), [b.requestId]);
  assert.deepEqual(ids(await api('/events/search?limit=10&ip_address=2001:db8::/32')), [c.requestId]);
  const first = await api('/events/search?limit=2');
  assert.deepEqual([ids(first), typeof first.json.paginationKey], [[c.requestId, b.requestId], 'string']);
  const second = await api('/events/search?limit=2&pagination_key=' + first.json.paginationKey);
  assert.deepEqual([ids(second), second.json.paginationKey], [[a.requestId], undefined]);
  for (const [query, message] of [['', 'invalid limit'], ['limit=0', 'invalid limit'], ['limit=x', 'invalid limit'], ['limit=1&bot=maybe', 'invalid bot type'],
    ['limit=1&ip_address=203.0.113.9', 'invalid ip address'], ['limit=1&ip_address=1.2.3.0/33', 'invalid ip address'], ['limit=1&reverse=yes', 'invalid reverse param'],
    ['limit=1&start=-5', 'invalid start time'], ['limit=1&end=soon', 'invalid end time'], ['limit=1&visitor_id=a%20b', 'invalid visitor id'],
    ['limit=1&linked_id=' + 'x'.repeat(257), "linked_id can't be greater than 256 characters long"], ['limit=1&pagination_key=abc', 'invalid pagination key'], ['limit=1&vpn=1', 'invalid vpn']])
    assert.deepEqual(await api('/events/search?' + query), { status: 400, json: { error: 'invalid_request', message } }, query);

  // DELETE /visitors/:id: the browser's token no longer finds it, so it gets a new visitorId.
  for (let i = 0; i < 120; i++) store.saveEvent({ ...store.getEvent(a.requestId), requestId: 'busy-' + i });
  const { deleteVisitor } = store;
  let left;
  store.deleteVisitor = visitorId => { left = store.visits(visitorId).length; return deleteVisitor(visitorId); };
  assert.deepEqual(await api('/visitors/' + a.visitorId, 'DELETE'), { status: 200, json: {} });
  assert.equal(left, 0, 'its events went in batches before');
  assert.deepEqual(await api('/visitors/' + a.visitorId, 'DELETE'), { status: 404, json: { error: 'not_found' } });
  assert.deepEqual((await api('/visitors/' + a.visitorId)).json.visits, []);
  assert.equal((await api('/events/' + a.requestId)).status, 404);
  const again = await identifyFrom('198.51.100.7', {}, { cookie: a.cookie });
  assert.notEqual(again.visitorId, a.visitorId);
  assert.equal((await api('/events/' + b.requestId)).status, 200, 'other visitors stay');
  assert.equal((await api('/events/' + a.requestId, 'POST')).status, 404);
});

test('default retention purges old events; zero keeps them', async t => {
  const store = openStore(':memory:');
  const now = Date.now();
  store.saveEvent({ requestId: 'old91', visitorId: 'old-visitor', timestamp: now - 91 * 86400000 });
  store.saveEvent({ requestId: 'old89', visitorId: 'kept-visitor', timestamp: now - 89 * 86400000 });
  const app = createServer({ store, tokenSecret: secret, apiKey });
  for (let i = 0; i < 50 && store.getEvent('old91'); i++) await new Promise(resolve => setTimeout(resolve, 5));
  assert.equal(store.getEvent('old91'), null);
  assert.ok(store.getEvent('old89'));
  assert.ok(store.visitor('kept-visitor'));
  await app.close();
  store.close();

  const keep = openStore(':memory:');
  keep.saveEvent({ requestId: 'old', visitorId: 'old', timestamp: now - 900 * 86400000 });
  const keepApp = createServer({ store: keep, tokenSecret: secret, apiKey, retentionDays: 0 });
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.ok(keep.getEvent('old'));
  await keepApp.close();
  keep.close();
});

test('rate limit: identify calls per IP per minute', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1, rateLimit: 2 });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const post = ip => call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip }, data: JSON.stringify(fixture) });
  const statuses = [];
  for (const ip of ['192.0.2.1', '192.0.2.1', '192.0.2.1', '192.0.2.2']) statuses.push((await post(ip)).status);
  assert.deepEqual(statuses, [200, 200, 429, 200]);
  const limited = await post('192.0.2.1');
  assert.deepEqual([JSON.parse(limited.body), limited.headers['retry-after']], [{ error: 'too_many_requests' }, '60']);
  assert.equal((await call(url + '/events/search?limit=1', { headers: { 'auth-api-key': apiKey } })).status, 200, 'the Server API is not limited');
});

test('default rate limit is 600 and zero disables it', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: true });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const post = () => call(url + '/identify', { method: 'POST', headers: { 'x-forwarded-for': '192.0.2.1' }, data: '{' });
  for (let i = 0; i < 600; i++) assert.equal((await post()).status, 400);
  assert.equal((await post()).status, 429);
  const unlimitedStore = openStore(':memory:');
  const unlimited = createServer({ store: unlimitedStore, tokenSecret: secret, apiKey, trustProxy: true, rateLimit: 0 });
  const { url: unlimitedUrl } = await start(unlimited);
  t.after(async () => { await unlimited.close(); unlimitedStore.close(); });
  for (let i = 0; i < 601; i++) assert.equal((await call(unlimitedUrl + '/identify', { method: 'POST', headers: { 'x-forwarded-for': '192.0.2.1' }, data: '{' })).status, 400);
});

test('daily limit: one address cannot fill the disk, whatever its minutes look like', () => {
  const MINUTE = 60000, start = 1800000000000;
  const flood = (perMinute, minutes, limiter = rateLimiter(600, 50000), from = start) => {
    let allowed = 0;
    for (let m = 0; m < minutes; m++) for (let i = 0; i < perMinute; i++) if (!limiter('192.0.2.1', from + m * MINUTE)) allowed++;
    return allowed;
  };
  assert.equal(flood(600, 1440), 50000);
  assert.equal(flood(2000, 100), 50000, 'calls refused by the minute do not use up the day');
  assert.equal(flood(34, 1440), 34 * 1440, 'under the daily average nothing is refused');
  const limiter = rateLimiter(600, 50000);
  flood(600, 100, limiter);
  assert.equal(limiter('192.0.2.1', start + 100 * MINUTE), 1340 * 60, 'seconds until the day is over');
  assert.equal(limiter('192.0.2.2', start + 100 * MINUTE), 0, 'another address');
  assert.equal(limiter('192.0.2.1', start + 1440 * MINUTE), 0, 'the next day');
  assert.equal(flood(600, 1440, rateLimiter(600)), 600 * 1440, 'no daily limit');
});

test('daily limit over HTTP: 429 with the seconds left; rateLimit 0 turns it off too', async t => {
  for (const [options, last] of [[{ dailyLimit: 2 }, 429], [{ dailyLimit: 0 }, 200], [{ dailyLimit: 2, rateLimit: 0 }, 200]]) {
    const store = openStore(':memory:');
    const app = createServer({ store, tokenSecret: secret, apiKey, ...options });
    t.after(async () => { await app.close(); store.close(); });
    const { url } = await start(app);
    const post = () => call(url + '/identify', { method: 'POST', data: JSON.stringify(fixture) });
    assert.deepEqual([(await post()).status, (await post()).status], [200, 200]);
    const third = await post();
    assert.equal(third.status, last, JSON.stringify(options));
    if (last === 429) assert.equal(third.headers['retry-after'], '86400');
  }
});

test('long request headers are cut in the stored event only', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, fingerproxy: true });
  const direct = createServer({ store, tokenSecret: secret, apiKey });
  const { url } = await start(app), { url: directUrl } = await start(direct);
  t.after(async () => { await app.close(); await direct.close(); store.close(); });
  const long = 'z'.repeat(3000);
  const post = async (url, headers) => store.getEvent(JSON.parse((await call(url + '/identify', { method: 'POST', headers, data: JSON.stringify(fixture) })).body).requestId);
  const e = await post(url, { 'user-agent': long + '1', 'x-ja4-fingerprint': 't13d1516h2_' + long, 'x-http2-fingerprint': long });
  for (const field of ['userAgent', 'ja4', 'http2']) assert.equal(e[field].length, 1024, field);
  const many = await post(directUrl, Object.fromEntries(Array.from({ length: 40 }, (_, i) => ['x'.repeat(90) + i, '1'])));
  assert.equal(many.headerOrder.length, 1024);
  const other = await post(url, { 'user-agent': long + 'y' });
  assert.notEqual(other.signals.uaFamily, e.signals.uaFamily, 'matching reads the whole User-Agent');
});

test('IPv6 rate limit groups /64; IPv4-mapped addresses stay per address', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: true, rateLimit: 2 });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const post = ip => call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip }, data: JSON.stringify(fixture) });
  const statuses = [];
  for (const ip of ['2001:db8:1:2::1', '2001:DB8:1:2::2', '2001:db8:1:2:9::3', '2001:db8:1:3::1']) statuses.push((await post(ip)).status);
  assert.deepEqual(statuses, [200, 200, 429, 200]);
  for (const ip of ['::ffff:192.0.2.1', '::ffff:192.0.2.2', '::ffff:192.0.2.3']) assert.equal((await post(ip)).status, 200);
});

test('malformed API paths return 400 after API key check', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  assert.equal((await call(url + '/events/%zz', { headers: { 'auth-api-key': apiKey } })).status, 400);
  assert.equal((await call(url + '/events/%zz')).status, 403);
  // Postgres refuses NUL in a query.
  for (const [method, path] of [['GET', '/events/%00'], ['PUT', '/events/a%00b'], ['GET', '/visitors/%00'], ['DELETE', '/visitors/a%00b']]) assert.equal((await call(url + path, { method, headers: { 'auth-api-key': apiKey }, data: method === 'PUT' ? '{"suspect":true}' : undefined })).status, 400, method + ' ' + path);
  const invalid = await call(url + '//');
  assert.equal(invalid.status, 400);
  assert.deepEqual(JSON.parse(invalid.body), { error: 'invalid_request', message: 'invalid path' });
});

test('webhook retries failed deliveries and logs once after final failure', async t => {
  let deliveries = 0;
  const received = [];
  let status = 503;
  const receiver = createHttpServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => { deliveries++; received.push([Buffer.concat(chunks).toString(), req.headers['fpjs-event-signature']]); res.statusCode = status; res.end(); });
  });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => receiver.close(resolve)));
  const store = openStore(':memory:');
  const log = t.mock.method(console, 'error');
  const app = createServer({ store, tokenSecret: secret, apiKey, webhook: { url: 'http://127.0.0.1:' + receiver.address().port, secret: 'hook-secret' } });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const response = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value }, data: JSON.stringify(fixture) });
  assert.equal(response.status, 200);
  for (let i = 0; i < 100 && deliveries < 1; i++) await new Promise(resolve => setTimeout(resolve, 10));
  const event = store.getEvent(JSON.parse(response.body).requestId);
  await store.dueWebhooks(Number.MAX_SAFE_INTEGER, 0, 100);
  status = 200;
  for (let i = 0; i < 100 && deliveries < 2; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(deliveries, 2);
  assert.deepEqual(received[0], received[1]);
  await store.dueWebhooks(Number.MAX_SAFE_INTEGER, 0, 100);
  assert.deepEqual(await store.dueWebhooks(Number.MAX_SAFE_INTEGER, 0, 100), []);
  assert.equal(log.mock.calls.length, 0);
  assert.ok(event);
});

test('webhook: a redirect is a failed delivery, not followed', async t => {
  const seen = [];
  const receiver = createHttpServer((req, res) => {
    seen.push(req.method + ' ' + req.url);
    req.resume();
    res.writeHead(seen.length === 1 ? 302 : 200, { location: '/moved' }).end();
  });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => receiver.close(resolve)));
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, webhook: { url: 'http://127.0.0.1:' + receiver.address().port + '/hook', secret: 'hook-secret' } });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  assert.equal((await call(url + '/identify', { method: 'POST', data: JSON.stringify(fixture) })).status, 200);
  for (let i = 0; i < 500 && seen.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(seen, ['POST /hook', 'POST /hook'], 'sent again after 1 s, to the same address');
});

test('webhook: at most 100 direct deliveries at once, the timer sends the rest', async t => {
  const waiting = [];
  const received = [];
  let hang = true;
  const receiver = createHttpServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => { received.push(JSON.parse(Buffer.concat(chunks).toString()).requestId); if (hang) waiting.push(res); else res.end(); });
  });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  const store = openStore(':memory:');
  const settled = t.mock.method(store, 'setWebhook');
  const app = createServer({ store, tokenSecret: secret, apiKey, webhook: { url: 'http://127.0.0.1:' + receiver.address().port, secret: 'hook-secret' } });
  const { url } = await start(app);
  t.after(async () => { await app.close(); receiver.closeAllConnections(); await new Promise(resolve => receiver.close(resolve)); store.close(); });
  const until = async ready => { for (let i = 0; i < 500 && !ready(); i++) await new Promise(resolve => setTimeout(resolve, 10)); };
  const visit = async () => JSON.parse((await call(url + '/identify', { method: 'POST', data: '{"components":{}}' })).body).requestId;
  const ids = [];
  for (let i = 0; i < 130; i++) ids.push(await visit());
  await until(() => received.length >= 100);
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal(received.length, 100, 'the receiver hangs: no more than 100 connections');
  hang = false;
  for (const res of waiting) res.end();
  await until(() => settled.mock.callCount() === 100);
  ids.push(await visit());
  await until(() => settled.mock.callCount() === 101);
  assert.equal(received.at(-1), ids.at(-1), 'a free place is used again');
  // The other 30 are stored as pending; their lease is cut short here.
  assert.equal((await store.dueWebhooks(Number.MAX_SAFE_INTEGER, 0, 1000)).length, 30);
  await until(() => received.length >= 131);
  assert.deepEqual(received.toSorted(), ids.toSorted(), 'every event once');
});

test('X-Forwarded-For entries with a port: the port is no part of the address', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, trustProxy: 1, rateLimit: 5 });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const from = entry => call(url + '/identify', { method: 'POST', headers: { 'user-agent': fixture.botd.userAgent.value, 'x-forwarded-for': '10.9.9.9:1, ' + entry }, data: JSON.stringify(fixture) });
  const visitors = new Set();
  for (let port = 5000; port < 5005; port++) {
    const { requestId, visitorId } = JSON.parse((await from('203.0.113.9:' + port)).body);
    visitors.add(visitorId);
    assert.deepEqual([store.getEvent(requestId).ip, store.getEvent(requestId).ipPrefix], ['203.0.113.9', '203.0.113']);
  }
  assert.equal(visitors.size, 1, 'one browser without its stored ID, each time from another port');
  assert.equal((await from('203.0.113.9:5005')).status, 429, 'one address for the rate limit too');
  for (const [entry, ip] of [['[2001:db8::1]:5000', '2001:db8::1'], ['[2001:db8::1]', '2001:db8::1'], ['2001:db8::1', '2001:db8::1'], ['2001:db8:1::5000', '2001:db8:1::5000'], ['::ffff:198.51.100.7', '::ffff:198.51.100.7'], ['198.51.100.8', '198.51.100.8']])
    assert.equal(store.getEvent(JSON.parse((await from(entry)).body).requestId).ip, ip, entry);
});

test('the handler in a backend with its own HTTPS sets a Secure cookie, over plain HTTP it does not', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const backends = [createHttpsServer({ key, cert }, app.handler), createHttpServer(app.handler)];
  t.after(async () => { for (const backend of backends) await new Promise(resolve => backend.close(resolve)); await app.close(); store.close(); });
  for (const [backend, secure] of [[backends[0], true], [backends[1], false]]) {
    await new Promise(resolve => backend.listen(0, '127.0.0.1', resolve));
    const { headers } = await call((secure ? 'https' : 'http') + '://127.0.0.1:' + backend.address().port + '/identify', { method: 'POST', secure, data: '{"components":{}}' });
    assert.equal(/; Secure$/.test(headers['set-cookie'][0]), secure, headers['set-cookie'][0]);
  }
});

test('HEAD answers like GET, without the body', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  for (const path of ['/health', '/', '/agent.js', '/fp.esm.js']) {
    const [head, get] = [await call(url + path, { method: 'HEAD' }), await call(url + path)];
    assert.deepEqual([head.status, head.body, head.headers['content-type'], head.headers.etag], [200, '', get.headers['content-type'], get.headers.etag], path);
  }
  assert.equal((await call(url + '/identify', { method: 'HEAD' })).status, 404);
});

test('pending webhook survives server restart on file database', async t => {
  const directory = mkdtempSync(tmpdir() + '/visitorprint-');
  const file = directory + '/events.db';
  let app = null;
  let store = null;
  let deliveries = 0;
  let status = 503;
  const requestIds = [];
  const receiver = createHttpServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => { deliveries++; requestIds.push(JSON.parse(Buffer.concat(chunks).toString()).requestId); res.statusCode = status; res.end(); });
  });
  try { await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve)); }
  catch (error) { rmSync(directory, { recursive: true, force: true, maxRetries: 5 }); throw error; }
  t.after(async () => {
    if (app) await app.close();
    if (store) store.close();
    receiver.closeAllConnections();
    if (receiver.listening) await new Promise(resolve => receiver.close(resolve));
    rmSync(directory, { recursive: true, force: true, maxRetries: 5 });
  });
  const webhook = { url: 'http://127.0.0.1:' + receiver.address().port, secret: 'hook-secret' };
  store = openStore(file);
  app = createServer({ store, tokenSecret: secret, apiKey, webhook });
  const { url } = await start(app);
  const response = await call(url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value }, data: JSON.stringify(fixture) });
  assert.equal(response.status, 200);
  for (let i = 0; i < 100 && deliveries < 1; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(deliveries, 1);
  await new Promise(resolve => setTimeout(resolve, 100));
  await app.close();
  app = null;
  store.close();
  store = null;
  store = openStore(file);
  status = 200;
  app = createServer({ store, tokenSecret: secret, apiKey, webhook });
  for (let i = 0; i < 150 && deliveries < 2; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(deliveries, 2);
  assert.equal(requestIds[1], requestIds[0]);
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual(await store.dueWebhooks(Number.MAX_SAFE_INTEGER, 0, 100), []);
});

test('static files: brotli or gzip as accepted, an ETag, and 304 for a returning page', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const plain = await call(url + '/fp.esm.js');
  assert.equal(plain.headers['content-encoding'], undefined);
  assert.equal(plain.headers.vary, 'accept-encoding');
  assert.match(plain.headers.etag, /^"[\w-]{43}"$/);
  assert.ok(plain.body.includes('murmurX64Hash128'));
  const same = buffer => buffer;
  for (const [accept, coding, decode] of [['gzip, deflate, br, zstd', 'br', brotliDecompressSync], ['GZIP', 'gzip', gunzipSync],
    ['br;q=0, gzip;q=0.5', 'gzip', gunzipSync], ['br; q=0.000, gzip;q=0', undefined, same], ['identity', undefined, same]]) {
    const r = await call(url + '/fp.esm.js', { headers: { 'accept-encoding': accept } });
    assert.equal(r.headers['content-encoding'], coding, accept);
    assert.deepEqual(decode(r.raw), plain.raw, accept);
    assert.equal(r.headers.etag, coding ? plain.headers.etag.slice(0, -1) + '-' + coding + '"' : plain.headers.etag, accept);
  }
  const br = await call(url + '/fp.esm.js', { headers: { 'accept-encoding': 'br' } });
  const returning = await call(url + '/fp.esm.js', { headers: { 'if-none-match': 'W/"other", ' + br.headers.etag, 'accept-encoding': 'br' } });
  assert.deepEqual([returning.status, returning.body, returning.headers.etag], [304, '', br.headers.etag]);
  assert.equal((await call(url + '/fp.esm.js', { headers: { 'if-none-match': br.headers.etag, 'accept-encoding': 'gzip' } })).status, 200, 'a brotli copy does not stand for gzip');
  assert.equal((await call(url + '/fp.esm.js', { headers: { 'if-none-match': plain.headers.etag } })).status, 304);
  assert.equal((await call(url + '/fp.esm.js', { headers: { 'if-none-match': '"old"' } })).status, 200);
  assert.equal((await call(url + '/agent.js', { headers: { 'if-none-match': plain.headers.etag } })).status, 200, 'another file, another ETag');
});

test('a long accept-encoding does not hold up the server', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const { url } = await start(app);
  t.after(async () => { await app.close(); store.close(); });
  const accept = 'gzip ; q=1, x' + ' '.repeat(15000) + 'y';
  assert.equal((await call(url + '/fp.esm.js', { headers: { 'accept-encoding': accept } })).headers['content-encoding'], 'gzip');
  const started = performance.now();
  for (let i = 0; i < 10; i++) await call(url + '/fp.esm.js', { headers: { 'accept-encoding': accept } });
  assert.ok(performance.now() - started < 600, 'ten took ' + Math.round(performance.now() - started) + ' ms; each took over 100 when the time grew with the square of the length');
});

test('options that would silently turn a protection off are refused', async () => {
  const store = openStore(':memory:');
  try {
    const options = { store, tokenSecret: secret, apiKey };
    for (const bad of [{ tokenSecret: 'change-me' }, { apiKey: 'change-me' }, { oldTokenSecret: 'change-me' }, { rateLimit: NaN }, { rateLimit: -1 }, { rateLimit: null }, { rateLimit: '' }, { rateLimit: true }, { dailyLimit: null }, { retentionDays: false }, { trustProxy: '' }, { dailyLimit: NaN }, { retentionDays: NaN }, { highActivity: NaN }, { trustProxy: NaN }, { sealKey: 'abc' }, { webhook: { url: 'nowhere', secret: 's' } }, { webhook: { url: 'localhost:3000/hook', secret: 's' } }, { webhook: { url: 'ftp://127.0.0.1/', secret: 's' } }, { webhook: { url: 'http://user:password@127.0.0.1/', secret: 's' } }, { webhook: { url: 'http://127.0.0.1/' } }]) {
      assert.throws(() => createServer({ ...options, ...bad }), TypeError, JSON.stringify(bad));
    }
    await createServer({ ...options, rateLimit: 0, retentionDays: 0, highActivity: 0, trustProxy: true, sealKey }).close();
    await createServer({ ...options, trustProxy: false }).close();
  } finally { store.close(); }
});

test('the command stops with a message on a wrong environment', () => {
  const dir = mkdtempSync(join(tmpdir(), 'visitorprint-env-'));
  try {
    for (const [name, env] of [['TLS_CERT', { TLS_KEY: 'key.pem' }], ['WEBHOOK_SECRET', { WEBHOOK_URL: 'http://127.0.0.1/' }], ['FULL_URL', { FULL_URL: 'true' }], ['tokenSecret', { TOKEN_SECRET: 'change-me' }], ['apiKey', { API_KEY: 'change-me' }], ['rateLimit', { RATE_LIMIT: 'abc' }], ['dailyLimit', { DAILY_LIMIT: 'abc' }], ['retentionDays', { RETENTION_DAYS: '7d' }], ['sealKey', { SEAL_KEY: 'abc' }], ['webhook', { WEBHOOK_URL: 'localhost:3000/hook', WEBHOOK_SECRET: 's' }]]) {
      const run = spawnSync(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))], { cwd: dir, env: { SystemRoot: process.env.SystemRoot, PATH: process.env.PATH, HOST: '127.0.0.1', PORT: '0', TOKEN_SECRET: 's', API_KEY: 'k', ...env }, encoding: 'utf8', timeout: 10000 });
      assert.equal(run.status, 1, name + ': ' + run.stdout + run.stderr);
      assert.match(run.stderr, new RegExp('^visitorprint: .*' + name, 'm'));
    }
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); }
});

test('an empty DB_FILE is the default file, not a temporary database', { timeout: 20000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'visitorprint-file-'));
  const child = spawn(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))], { cwd: dir, env: { SystemRoot: process.env.SystemRoot, PATH: process.env.PATH, HOST: '127.0.0.1', PORT: '0', TOKEN_SECRET: 's', API_KEY: 'k', DB_FILE: '' }, stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    await once(child.stdout, 'data');
    assert.equal(existsSync(join(dir, 'visitorprint.db')), true);
  } finally {
    child.kill('SIGKILL');
    await once(child, 'exit');
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('a server error is logged with its reason, a client that leaves is not', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const log = t.mock.method(console, 'error', () => {});
  try {
    const { port, url } = await app.listen();
    const socket = connect(port, '127.0.0.1');
    await once(socket, 'connect');
    const seen = once(app.server, 'request');
    socket.write('POST /identify HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{');
    const [req] = await seen;
    socket.destroy();
    await new Promise(resolve => req.on('error', () => {}).on('close', resolve));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(log.mock.callCount(), 0);
    const data = JSON.stringify({ components: {} });
    for (const error of [new Error('database or disk is full'), new TypeError('a bug')]) {
      store.saveEvent = () => { throw error; };
      const answer = await call(url + '/identify?email=a%40b.example', { method: 'POST', data });
      assert.deepEqual([answer.status, answer.body], [500, '{"error":"internal"}']);
      const line = log.mock.calls.at(-1).arguments.join(' ');
      assert.ok(line.startsWith('POST /identify: ') && line.includes(error.message) && !line.includes('email'), line);
    }
    assert.equal(log.mock.callCount(), 2);
  } finally { await app.close(); store.close(); }
});

test('TLS: a connection that never finishes its request is closed', { timeout: 20000 }, async () => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, tls: { key, cert } });
  assert.equal(app.server.requestTimeout, 30000);
  Object.assign(app.server, { headersTimeout: 300, requestTimeout: 300, connectionsCheckingInterval: 100 });
  try {
    const { port } = await app.listen();
    const hello = readFileSync(new URL('./fixtures/edge-hello.bin', import.meta.url));
    const raw = connect(port, '127.0.0.1', () => raw.write(hello));
    const half = tlsConnect({ port, host: '127.0.0.1', ca: cert, servername: 'localhost' }, () => half.write('POST /identify HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{'));
    await Promise.all([raw, half].map(socket => { socket.on('error', () => {}); socket.resume(); return new Promise(resolve => socket.on('close', resolve)); }));
  } finally { await app.close(); store.close(); }
});

test('TLS: a ClientHello that drips in byte by byte is joined twice, not at every byte', { timeout: 20000 }, async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey, tls: { key, cert } });
  try {
    const { port } = await app.listen();
    const hello = readFileSync(new URL('./fixtures/edge-hello.bin', import.meta.url));
    const socket = connect(port, '127.0.0.1').setNoDelay();
    const answer = once(socket, 'data');
    const concat = t.mock.method(Buffer, 'concat');
    for (const byte of hello) { socket.write(Buffer.of(byte)); await new Promise(resolve => setImmediate(resolve)); }
    await answer;
    const joined = concat.mock.calls.map(call => call.arguments[0].length);
    assert.ok(joined.length === 2 && joined[1] > 50, joined.length + ' joins');
    socket.destroy();
  } finally { await app.close(); store.close(); }
});

test('GET /health answers 200 while the database does', async t => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: secret, apiKey });
  const log = t.mock.method(console, 'error', () => {});
  try {
    const { url } = await app.listen();
    const healthy = await call(url + '/health');
    assert.deepEqual([healthy.status, healthy.body, healthy.headers['cache-control']], [200, '{"status":"ok"}', 'no-store']);
    store.visitor = async () => { throw new Error('database down'); };
    assert.equal((await call(url + '/health')).status, 500);
    assert.match(log.mock.calls[0].arguments[0], /^GET \/health: Error: database down/);
  } finally { await app.close(); store.close(); }
});

test('the command closes its database and exits 0 on SIGTERM', { skip: process.platform === 'win32' && 'no SIGTERM on Windows', timeout: 20000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'visitorprint-stop-'));
  const child = spawn(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))], { cwd: dir, env: { PATH: process.env.PATH, HOST: '127.0.0.1', PORT: '0', TOKEN_SECRET: 's', API_KEY: 'k' }, stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    await once(child.stdout, 'data');
    assert.equal(existsSync(join(dir, 'visitorprint.db-wal')), true);
    child.kill('SIGTERM');
    assert.deepEqual(await once(child, 'exit'), [0, null]);
    assert.equal(existsSync(join(dir, 'visitorprint.db-wal')), false, 'a closed SQLite database leaves no -wal file');
  } finally { child.kill('SIGKILL'); rmSync(dir, { recursive: true, force: true }); }
});
