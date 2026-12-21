import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { FingerprintJsServerApiClient, RequestError, TooManyRequestsError, SdkError, DecryptionAlgorithm, unsealEventsResponse, isValidWebhookSignature } from 'visitorprint';
import { createServer, openStore } from 'visitorprint/server';
import FingerprintJS, { load } from 'visitorprint/agent';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const sealKey = randomBytes(32);

test('the package: a backend mounts the server under /fp, calls it with the client and checks its webhook', async t => {
  assert.equal(FingerprintJS.load, load, "import FingerprintJS from 'visitorprint/agent' as from '@fingerprintjs/fingerprintjs-pro'");
  const require = createRequire(import.meta.url);
  assert.equal(require('visitorprint/server').createServer, createServer, 'a CommonJS backend can require() the server');
  assert.equal(require('visitorprint').FingerprintJsServerApiClient, FingerprintJsServerApiClient);
  const store = openStore(':memory:');
  let app, hook;
  const hooked = new Promise(resolve => { hook = resolve; });
  // The backend's own server: /fp/... goes to visitorprint with the prefix cut, /hook receives its webhook, the rest is the backend's.
  const backend = createHttpServer((req, res) => {
    if (req.url.startsWith('/fp/')) { req.url = req.url.slice(3); app.handler(req, res); return; }
    if (req.url === '/hook') {
      const chunks = [];
      req.on('data', chunk => chunks.push(chunk));
      req.on('end', () => { hook({ header: req.headers['fpjs-event-signature'], data: Buffer.concat(chunks) }); res.end(); });
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' }).end('backend');
  });
  await new Promise(resolve => backend.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + backend.address().port;
  app = createServer({ store, tokenSecret: 'client-test', apiKey: 'client-key', sealKey: sealKey.toString('base64'), webhook: { url: base + '/hook', secret: 'hook-secret' } });
  t.after(async () => { backend.closeAllConnections(); await new Promise(resolve => backend.close(resolve)); store.close(); });

  assert.equal(await (await fetch(base + '/')).text(), 'backend');
  const agentScript = await fetch(base + '/fp/agent.js');
  assert.equal(agentScript.status, 200);
  assert.match(await agentScript.text(), /export default \{ load \}/);

  const response = await fetch(base + '/fp/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value }, body: JSON.stringify({ ...fixture, linkedId: 'order-1' }) });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.match(response.headers.get('set-cookie'), /^_fpv=/);

  const client = new FingerprintJsServerApiClient({ endpoint: base + '/fp/', apiKey: 'client-key' });
  const event = await client.getEvent(result.requestId);
  assert.equal(event.visitorId, result.visitorId);
  assert.equal(event.linkedId, 'order-1');

  // The webhook: its raw body and fpjs-event-signature header.
  const { header, data } = await hooked;
  assert.deepEqual(JSON.parse(data), event);
  assert.equal(isValidWebhookSignature({ header, data, secret: 'hook-secret' }), true);
  assert.equal(isValidWebhookSignature({ header: 'v1=00,' + header, data, secret: 'hook-secret' }), true, 'several signatures while rotating');
  assert.equal(isValidWebhookSignature({ header, data: Buffer.concat([data, Buffer.from(' ')]), secret: 'hook-secret' }), false);
  assert.equal(isValidWebhookSignature({ header, data, secret: 'other' }), false);
  assert.equal(isValidWebhookSignature({ header: null, data, secret: 'hook-secret' }), false);

  // sealedResult, as the browser hands it to the backend (base64) and as bytes; the old key may stay listed.
  const keys = [{ key: randomBytes(32), algorithm: 'aes-256-gcm' }, { key: sealKey, algorithm: DecryptionAlgorithm.Aes256Gcm }];
  assert.deepEqual(await unsealEventsResponse(result.sealedResult, keys), event);
  assert.deepEqual(await unsealEventsResponse(Buffer.from(result.sealedResult, 'base64'), keys), event);
  await assert.rejects(unsealEventsResponse(result.sealedResult, [keys[0]]), /unseal failed/);
  await assert.rejects(unsealEventsResponse(result.sealedResult, [{ key: sealKey, algorithm: 'aes-128-cbc' }]), /Unsupported decryption algorithm/);

  assert.equal(await client.updateEvent({ linkedId: 'order-2', tag: { note: 'chargeback' }, suspect: true }, result.requestId), undefined);
  const updated = await client.getEvent(result.requestId);
  assert.deepEqual([updated.linkedId, updated.tag, updated.suspect], ['order-2', { note: 'chargeback' }, true]);
  const page = await client.searchEvents({ limit: 1, linked_id: 'order-2', suspect: true, vpn: undefined });
  assert.deepEqual(page.events.map(e => e.requestId), [result.requestId]);
  const visits = await client.getVisits(result.visitorId, { limit: 10 });
  assert.equal(visits.visitorId, result.visitorId);
  assert.deepEqual(visits.visits.map(e => e.requestId), [result.requestId]);

  // Errors: RequestError with the server's error code and message.
  const fails = async (promise, statusCode, errorCode, message) => {
    const error = await promise.then(() => null, e => e);
    assert.ok(error instanceof RequestError && error instanceof SdkError, String(error));
    assert.deepEqual([error.statusCode, error.errorCode, error.message, error.responseBody.error], [statusCode, errorCode, message, errorCode]);
    return error;
  };
  await fails(client.searchEvents({ limit: 0 }), 400, 'invalid_request', 'invalid limit');
  await fails(client.updateEvent({ color: 'red' }, result.requestId), 400, 'invalid_request', 'request body is not valid');
  await fails(client.getEvent('no-such-event'), 404, 'not_found', 'not_found');
  await fails(client.getEvent('a/b?c'), 404, 'not_found', 'not_found'); // one path segment, not a route
  await fails(new FingerprintJsServerApiClient({ endpoint: base + '/fp', apiKey: 'wrong' }).getEvent(result.requestId), 403, 'forbidden', 'forbidden');
  assert.throws(() => new FingerprintJsServerApiClient({ endpoint: base + '/fp' }), TypeError);
  await assert.rejects(client.getEvent(''), TypeError);
  assert.equal(await client.deleteVisitorData(result.visitorId), undefined);
  await fails(client.deleteVisitorData(result.visitorId), 404, 'not_found', 'not_found');

  // A proxy in front that throttles (visitorprint limits only /identify), and one that answers HTML.
  const throttled = new FingerprintJsServerApiClient({ endpoint: base, apiKey: 'client-key', fetch: async () => Response.json({ error: 'too_many_requests' }, { status: 429, headers: { 'retry-after': '60' } }) });
  const limited = await fails(throttled.getVisits('v'), 429, 'too_many_requests', 'too_many_requests');
  assert.ok(limited instanceof TooManyRequestsError);
  assert.equal(limited.retryAfter, 60);
  const html = new FingerprintJsServerApiClient({ endpoint: base, apiKey: 'client-key', fetch: async () => new Response('<html>', { status: 502 }) });
  const broken = await html.getEvent('x').then(() => null, e => e);
  assert.ok(broken instanceof SdkError && !(broken instanceof RequestError));
  assert.equal(broken.response.status, 502);
});
