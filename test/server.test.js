import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { request, createServer as createHttpServer } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { connect } from 'node:net';
import { createHmac, randomBytes } from 'node:crypto';
import { openStore } from '../src/store.js';
import { createServer } from '../src/server.js';
import { unseal } from '../src/seal.js';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const cert = readFileSync(new URL('./fixtures/test-cert.pem', import.meta.url));
const key = readFileSync(new URL('./fixtures/test-key.pem', import.meta.url));
const secret = 'test-secret';
const apiKey = 'test-api-key';
const sealKey = randomBytes(32).toString('base64');

function call(url, { method = 'GET', headers = {}, data, secure = false } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const send = secure ? httpsRequest : request;
    const req = send(target, { method, headers, agent: false, ...(secure ? { ca: cert, servername: 'localhost' } : {}) }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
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
