import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { SEAL_HEADER, seal, unseal, signWebhook, verifyWebhook } from '../src/seal.js';

const key = randomBytes(32);
const otherKey = randomBytes(32);

test('seal wire format, nonce randomness, and key rotation', () => {
  const value = { visitorId: 'abc', confidence: 0.99 };
  const first = seal(value, key);
  const second = seal(value, key);
  assert.notEqual(first, second);
  const bytes = Buffer.from(first, 'base64');
  assert.deepEqual(bytes.subarray(0, 4), SEAL_HEADER);
  const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(4, 16));
  decipher.setAuthTag(bytes.subarray(-16));
  assert.deepEqual(JSON.parse(inflateRawSync(Buffer.concat([decipher.update(bytes.subarray(16, -16)), decipher.final()])).toString()), value);
  assert.deepEqual(unseal(first, [otherKey, key]), value);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const encrypted = Buffer.concat([cipher.update(deflateRawSync(Buffer.from(JSON.stringify(value)))), cipher.final()]);
  const independent = Buffer.concat([SEAL_HEADER, nonce, encrypted, cipher.getAuthTag()]).toString('base64');
  assert.deepEqual(unseal(independent, key), value);
  assert.deepEqual(unseal(seal(value, key.toString('base64')), key.toString('base64')), value);
});

test('unseal rejects invalid data and keys', () => {
  const encoded = seal({ ok: true }, key);
  assert.throws(() => unseal(encoded, otherKey));
  assert.throws(() => unseal(encoded, []));
  assert.throws(() => unseal('', key), /header/);
  assert.throws(() => unseal(seal({ ok: true }, Buffer.alloc(32)), Buffer.alloc(16)), /32 bytes/);
  assert.throws(() => seal({}, Buffer.alloc(31)), /32 bytes/);
  for (const damaged of [Buffer.from(encoded, 'base64').map((byte, i) => i === 20 ? byte ^ 1 : byte).toString('base64'), Buffer.from([0, 0, 0, 0, ...Buffer.from(encoded, 'base64').subarray(4)]).toString('base64')]) {
    assert.throws(() => unseal(damaged, key));
  }
});

test('webhook signatures support rotation and reject invalid signatures', () => {
  const body = Buffer.from('{"a":1}');
  const secret = 'sec';
  assert.equal(signWebhook(body.toString(), secret), 'v1=' + createHmac('sha256', secret).update('{"a":1}').digest('hex'));
  assert.equal(verifyWebhook('v1=deadbeef,' + signWebhook(body, secret), body, secret), true);
  assert.equal(verifyWebhook('v2=' + signWebhook(body, secret).slice(3), body, secret), false);
  assert.equal(verifyWebhook(undefined, body, secret), false);
  assert.equal(verifyWebhook('', body, secret), false);
  assert.equal(verifyWebhook(signWebhook(body, 'wrong'), body, secret), false);
  assert.equal(verifyWebhook(signWebhook(body, secret), Buffer.from('tampered'), secret), false);
});
