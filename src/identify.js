import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { detect, detectors } from '@fingerprintjs/botd';
import { signalsFrom, bestMatch, matchKeys, THRESHOLD, WIDE_THRESHOLD } from './match.js';
import { detectVpn, ipv6Groups } from './network.js';

export const MIN_SIGNALS = 10;

export function ipPrefix(ip) {
  if (typeof ip !== 'string' || !ip) return null;
  const ipv4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(ip);
  if (ipv4) return ipv4.slice(1).every(part => Number(part) <= 255) ? ipv4.slice(1, 4).join('.') : null;
  return ipv6Groups(ip)?.slice(0, 4).map(group => parseInt(group, 16).toString(16)).join(':') ?? null;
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
  const { components, botd, userAgent, ja4, http2, bot } = input ?? {};
  const reasons = [];
  if (bot?.result === 'unknown') reasons.push('botd_missing');
  if (typeof botd?.userAgent?.value === 'string' && botd.userAgent.value !== userAgent) reasons.push('ua_header_mismatch');
  if (typeof ja4 === 'string' && /Mozilla\/5\.0/.test(userAgent ?? '') && ja4.slice(8, 10) === '00') reasons.push('tls_ua_mismatch');
  const platform = components?.platform?.value;
  // An iPhone showing the desktop site (measured on iOS 27.3 Safari) and iPadOS Safari by default send a Mac User-Agent,
  // and FingerprintJS reports iPhone or iPad there.
  if (typeof platform === 'string' && ((userAgent?.includes('Windows') && !platform.startsWith('Win')) || (userAgent?.includes('Macintosh') && !/^(Mac|iPhone|iPad|iPod)/.test(platform)) || (userAgent?.includes('Linux') && !userAgent.includes('Android') && !platform.startsWith('Linux')))) reasons.push('platform_mismatch');
  // HTTP/2 pseudo-header order is fixed per network stack (measured on Edge 159 and Firefox 159 through fingerproxy).
  const pseudoOrder = typeof http2 === 'string' ? http2.split('|')[3] : undefined;
  const expectedOrder = /Firefox\//.test(userAgent ?? '') ? 'm,p,a,s' : /Chrome\//.test(userAgent ?? '') ? 'm,a,s,p' : null;
  if (pseudoOrder && expectedOrder && pseudoOrder !== expectedOrder) reasons.push('http2_ua_mismatch');
  return { result: reasons.length > 0, reasons };
}

// Calls for one IP prefix run one after another: two first visits of a browser arriving together (two tabs, a page calling
// get() twice) must not both look up before either saves, which awaiting the store would otherwise allow. The queue covers
// one process; a store with locked() (Postgres) extends it across processes, and the queue keeps waiting calls from each
// holding a pooled connection.
const queues = new Map();
export function identify(options) {
  const key = ipPrefix(options.ip);
  const { store } = options;
  const run = (queues.get(key) ?? Promise.resolve()).then(() => store.locked ? store.locked(key, s => identifyNow({ ...options, store: s })) : identifyNow(options));
  const tail = run.catch(() => {});
  queues.set(key, tail);
  tail.then(() => { if (queues.get(key) === tail) queues.delete(key); });
  return run;
}

// The store may be synchronous (SQLite) or return promises (Postgres); every call is awaited.
async function identifyNow({ store, body, ip = null, userAgent = null, ja4 = null, http2 = null, headerOrder = null, ipInfo = null, tcp = null, cookieToken = null, tokenSecret, now = Date.now(), threshold = THRESHOLD, wideThreshold = WIDE_THRESHOLD, candidateDays = 30 }) {
  if (body === null || typeof body !== 'object' || Array.isArray(body) || body.components === null || typeof body.components !== 'object' || Array.isArray(body.components)) throw new TypeError('invalid body');
  const signals = signalsFrom({ components: body.components, ja4, userAgent, http2, headerOrder });
  const prefix = ipPrefix(ip);
  const tokens = [cookieToken, ...(Array.isArray(body.stored) ? body.stored : [])].filter(token => typeof token === 'string').slice(0, 5);
  let visitorId = null, method, score;
  for (const token of tokens) {
    const id = verifyToken(token, tokenSecret);
    if (id && await store.visitorExists(id)) {
      visitorId = id;
      method = 'stored';
      score = 1;
      break;
    }
  }
  let m = { visitorId: null, score: 0 };
  if (!visitorId) {
    if (Object.keys(signals).length >= MIN_SIGNALS) {
      // Visitors from the same /24 (/64) match at `threshold`. Visitors sharing only the ASN or the JA4 are far more
      // numerous, so they must look almost identical (see bench/fpstalker.mjs). The best score that passes its bar wins.
      // Not for phones and tablets: every unit of a model looks the same (one GPU, font set and screen; iOS Safari skips
      // canvas and audio), so that would merge strangers with the same model on one carrier, or anywhere through the JA4
      // (one per OS and browser version). They rely on the stored ID and their own network. Tablets showing the desktop
      // site send a desktop User-Agent with a touch screen: iPadOS Safari a Mac one (Macs report no touch points), Android
      // Chrome a Linux one (a Linux laptop with a touch screen counts too).
      const ua = userAgent ?? '';
      const handheld = /Mobi|Android|iPhone|iPad|iPod/.test(ua) || (/Macintosh|X11; Linux/.test(ua) && body.components.touchSupport?.value?.maxTouchPoints > 0);
      const since = now - candidateDays * 86400000;
      const { wideKey, heavyKey } = matchKeys(signals);
      const [nearCandidates, wideCandidates] = await Promise.all([
        store.candidates({ ipPrefix: prefix, ja4: null, since, perVisitor: 3, heavyKey }),
        handheld ? [] : store.candidates({ ipPrefix: null, ja4, asn: ipInfo?.asn ?? null, since, perVisitor: 3, heavyKey, wideKey }),
      ]);
      const near = bestMatch(signals, nearCandidates, threshold);
      const wide = bestMatch(signals, wideCandidates, Math.max(threshold, wideThreshold));
      m = (wide.visitorId || !near.visitorId) && wide.score > near.score ? wide : near;
    }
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
    http2: http2 ?? null,
    headerOrder: headerOrder ?? null,
    ipInfo: ipInfo ?? null,
    tcp: tcp ?? null,
    vpn: detectVpn(ipInfo, body.components.timezone?.value, now, userAgent, tcp),
    incognito: typeof body.incognito === 'boolean' ? body.incognito : null,
    userAgent: userAgent ?? null,
    url: typeof body.url === 'string' ? body.url.slice(0, 2048) : null,
    linkedId: typeof body.linkedId === 'string' ? body.linkedId.slice(0, 256) : null,
    tag,
    bot,
    tampering: checkTampering({ components: body.components, botd: body.botd, userAgent, ja4, http2, bot }),
    signals,
  };
  await store.saveEvent(event);
  return { event, visitorToken: signToken(visitorId, tokenSecret) };
}
