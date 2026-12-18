import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';

export const SEAL_HEADER = Buffer.from([0x9e, 0x85, 0xdc, 0xb1]);

function toKey(key) {
  const result = typeof key === 'string' ? Buffer.from(key, 'base64') : Buffer.from(key);
  if (result.length !== 32) throw new Error('key must be 32 bytes');
  return result;
}

export function seal(obj, key) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', toKey(key), nonce);
  const ciphertext = Buffer.concat([
    cipher.update(deflateRawSync(Buffer.from(JSON.stringify(obj)))),
    cipher.final(),
  ]);
  return Buffer.concat([SEAL_HEADER, nonce, ciphertext, cipher.getAuthTag()]).toString('base64');
}

export function unseal(sealed, keys) {
  const buf = Buffer.from(sealed, 'base64');
  if (buf.length < 32 || !buf.subarray(0, 4).equals(SEAL_HEADER)) {
    throw new Error('invalid sealed header');
  }
  const nonce = buf.subarray(4, 16);
  const ciphertext = buf.subarray(16, -16);
  const tag = buf.subarray(-16);
  for (const key of [].concat(keys)) {
    const decipher = createDecipheriv('aes-256-gcm', toKey(key), nonce);
    decipher.setAuthTag(tag);
    try {
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return JSON.parse(inflateRawSync(plaintext).toString('utf8'));
    } catch {
      continue;
    }
  }
  throw new Error('unseal failed');
}

export function signWebhook(body, secret) {
  return 'v1=' + createHmac('sha256', secret).update(body).digest('hex');
}

export function verifyWebhook(header, body, secret) {
  if (!header) return false;
  try {
    const want = Buffer.from(signWebhook(body, secret));
    return String(header).split(',').some(value => {
      const candidate = Buffer.from(value.trim());
      return candidate.length === want.length && timingSafeEqual(candidate, want);
    });
  } catch {
    return false;
  }
}
