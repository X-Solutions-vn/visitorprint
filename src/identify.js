import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { detect, detectors } from '@fingerprintjs/botd';
import { signalsFrom, bestMatch, THRESHOLD } from './match.js';

export const MIN_SIGNALS = 10;

export function ipPrefix(ip) {
  if (typeof ip !== 'string' || !ip) return null;
  const ipv4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(ip);
  if (ipv4) return ipv4.slice(1).every(part => Number(part) <= 255) ? ipv4.slice(1, 4).join('.') : null;
  if (!/^[0-9a-f:]+$/i.test(ip) || (ip.match(/::/g) ?? []).length > 1) return null;
  const compressed = ip.includes('::');
  const [head, tail = ''] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  if ([...left, ...right].some(group => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  const missing = 8 - left.length - right.length;
  if ((compressed && missing < 1) || (!compressed && missing !== 0)) return null;
  const groups = [...left, ...Array(compressed ? missing : 0).fill('0'), ...right];
  if (groups.length !== 8) return null;
  return groups.slice(0, 4).map(group => parseInt(group, 16).toString(16)).join(':');
}

export function signToken(visitorId, secret) {
  return visitorId + '.' + createHmac('sha256', secret).update(visitorId).digest('hex').slice(0, 32);
}

export function verifyToken(token, secret) {
  if (typeof token !== 'string') return null;
  try {
    const dot = token.lastIndexOf('.');
    if (dot <= 0) return null;
    const id = token.slice(0, dot);
    const mac = Buffer.from(token.slice(dot + 1));
    const expected = Buffer.from(createHmac('sha256', secret).update(id).digest('hex').slice(0, 32));
    return mac.length === expected.length && timingSafeEqual(mac, expected) ? id : null;
  } catch {
    return null;
  }
}

export function detectBot(botd) {
  if (botd === null || typeof botd !== 'object') return { result: 'unknown', kind: null };
  try {
    const [, result] = detect(botd, detectors);
    return result.bot ? { result: 'bad', kind: result.botKind } : { result: 'notDetected', kind: null };
  } catch {
    return { result: 'unknown', kind: null };
  }
}

export function checkTampering(input = {}) {
  const { components, botd, userAgent, ja4, bot } = input ?? {};
  const reasons = [];
  if (bot?.result === 'unknown') reasons.push('botd_missing');
  if (typeof botd?.userAgent?.value === 'string' && botd.userAgent.value !== userAgent) reasons.push('ua_header_mismatch');
  if (typeof ja4 === 'string' && /Mozilla\/5\.0/.test(userAgent ?? '') && ja4.slice(8, 10) === '00') reasons.push('tls_ua_mismatch');
  const platform = components?.platform?.value;
  if (typeof platform === 'string' && ((userAgent?.includes('Windows') && !platform.startsWith('Win')) || (userAgent?.includes('Macintosh') && !platform.startsWith('Mac')) || (userAgent?.includes('Linux') && !userAgent.includes('Android') && !platform.startsWith('Linux')))) reasons.push('platform_mismatch');
  return { result: reasons.length > 0, reasons };
}

export function identify({ store, body, ip = null, userAgent = null, ja4 = null, cookieToken = null, tokenSecret, now = Date.now(), threshold = THRESHOLD, candidateDays = 30 }) {
  if (body === null || typeof body !== 'object' || Array.isArray(body) || body.components === null || typeof body.components !== 'object' || Array.isArray(body.components)) throw new TypeError('invalid body');
  const signals = signalsFrom({ components: body.components, ja4, userAgent });
  const prefix = ipPrefix(ip);
  const tokens = [cookieToken, ...(Array.isArray(body.stored) ? body.stored : [])].filter(token => typeof token === 'string').slice(0, 5);
  let visitorId = null, method, score;
  for (const token of tokens) {
    const id = verifyToken(token, tokenSecret);
    if (id && store.visitorExists(id)) {
      visitorId = id;
      method = 'stored';
      score = 1;
      break;
    }
  }
  let m = { visitorId: null, score: 0 };
  if (!visitorId) {
    if (Object.keys(signals).length >= MIN_SIGNALS) m = bestMatch(signals, store.candidates({ ipPrefix: prefix, ja4, since: now - candidateDays * 86400000 }), threshold);
    if (m.visitorId) {
      visitorId = m.visitorId;
      method = 'fuzzy';
      score = m.score;
    } else {
      visitorId = randomBytes(10).toString('hex');
      method = 'new';
      score = 1 - m.score;
    }
  }
  const bot = detectBot(body.botd);
  let tag = null;
  if (body.tag !== null && typeof body.tag === 'object' && !Array.isArray(body.tag) && (Object.getPrototypeOf(body.tag) === Object.prototype || Object.getPrototypeOf(body.tag) === null)) {
    try { if (JSON.stringify(body.tag).length <= 16384) tag = body.tag; } catch {}
  }
  const event = {
    requestId: now + '.' + randomBytes(6).toString('base64url'),
    visitorId,
    visitorFound: method !== 'new',
    method,
    confidence: { score: Math.round(score * 1000) / 1000 },
    timestamp: now,
    ip: ip ?? null,
    ipPrefix: prefix,
    ja4: ja4 ?? null,
    userAgent: userAgent ?? null,
    url: typeof body.url === 'string' ? body.url.slice(0, 2048) : null,
    linkedId: typeof body.linkedId === 'string' ? body.linkedId.slice(0, 256) : null,
    tag,
    bot,
    tampering: checkTampering({ components: body.components, botd: body.botd, userAgent, ja4, bot }),
    signals,
  };
  store.saveEvent(event);
  return { event, visitorToken: signToken(visitorId, tokenSecret) };
}
