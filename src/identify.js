import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { detect, detectors } from '@fingerprintjs/botd';
import { signalsFrom, bestMatch, matchKeys, otherHardware, WEIGHTS, THRESHOLD, WIDE_THRESHOLD, WIDE_GATES } from './match.js';
import { detectVpn, ipv6Groups } from './network.js';

export const MIN_SIGNALS = 10;
// Mark fuzzy ancestry inside the signed ID so copying the token cannot turn similarity into proof.
const FUZZY_MARK = '.f';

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

// Apps send the IDs their platform keeps (README, Apps). The visitor is keyed by the most lasting one sent: MediaDrm (kept
// through most factory resets), else Android ID, else identifierForVendor. The Android ID is also a second key (kinds
// ['androidId']): another package can get another MediaDrm ID (it did on the Redmi), but apps signed with one key share the
// Android ID (Android 8 and later). Stored as an HMAC: no raw ID in the database, and servers with other secrets cannot join
// theirs. A constant (an all-zero UUID) would merge every device sending it: no key.
// ponytail: visitors are found, never merged: apps that each got a visitorId before this key (events without android_key)
// keep both.
const DEVICE_IDS = ['mediaDrmId', 'androidId', 'idfv'];
export function deviceKey(device, secret, kinds = DEVICE_IDS) {
  for (const kind of kinds) {
    const value = device?.[kind];
    if (typeof value === 'string' && /^[\w+/=:.-]{8,256}$/.test(value) && new Set(value.toLowerCase().replace(/[^0-9a-z]/g, '')).size > 1)
      return createHmac('sha256', secret).update(kind + ':' + value).digest('hex').slice(0, 32);
  }
  return null;
}

// A tag (identify body, PUT /events/:id): a plain object up to 16 KB of JSON and 100 levels deep, else null. 16 KB hold
// thousands of levels, too many for JSON.stringify once the tag is part of an event.
const shallow = (value, levels) => value === null || typeof value !== 'object' || (levels > 0 && Object.values(value).every(inner => shallow(inner, levels - 1)));
export function plainTag(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return null;
  try { return JSON.stringify(value).length <= 16384 && shallow(value, 100) ? value : null; } catch { return null; }
}

// Text from request headers, stored with the event: up to 16 KB from a client that wants to fill the disk, a few hundred
// characters from a browser. Cut only here; matching and the checks read all of it.
const headerText = value => value?.slice(0, 1024) ?? null;

// Velocity in Fingerprint's shape: counts over the last 5 minutes, hour and day, this event included
// ({ intervals: { '5m', '1h', '24h' } }; {} when there is nothing to count: no IP, no linkedId, no country database).
// ponytail: counts read at most VELOCITY_LIMIT earlier events per visitor, IP or linkedId; past that the 5 minutes and hour
// count those and the day is left out (Fingerprint also leaves out what it stops counting).
export const VELOCITY_LIMIT = 10000;
async function velocity(store, current, now) {
  const counts = await store.velocity({ ...current, now, limit: VELOCITY_LIMIT });
  const intervals = (of, column, known = true) => {
    if (!of || !known) return {};
    const { '24h': day, ...rest } = of[column];
    return { intervals: of.earlier >= VELOCITY_LIMIT ? rest : { ...rest, '24h': day } };
  };
  const { visitor, ip, linkedId } = counts;
  return {
    distinctIp: intervals(visitor, 'ip', visitor?.ip['24h'] > 0),
    distinctLinkedId: intervals(visitor, 'linked_id', visitor?.linked_id['24h'] > 0),
    distinctCountry: intervals(visitor, 'country', visitor?.country['24h'] > 0),
    events: intervals(visitor, 'events'),
    ipEvents: intervals(ip, 'events'),
    distinctIpByLinkedId: intervals(linkedId, 'ip', linkedId?.ip['24h'] > 0),
    distinctVisitorIdByLinkedId: intervals(linkedId, 'visitor_id'),
  };
}

// Software and virtual GPUs: Chromium without a GPU renders WebGL with SwiftShader (measured on Edge 159 with --disable-gpu),
// Linux VMs and containers with Mesa's llvmpipe/softpipe or virgl, Windows without a GPU driver with the Basic Render Driver.
const VIRTUAL_GPU = /SwiftShader|llvmpipe|softpipe|virgl|VMware|VirtualBox|SVGA3D|Parallels|QEMU|Hyper-V|Microsoft Basic Render/i;

// Fingerprint's suspect score: the weights of the signals that fired (docs.fingerprint.com/docs/suspect-score, web).
const SUSPECT_WEIGHTS = [
  [e => e.bot?.result === 'bad', 7], [e => e.incognito === true, 4], [e => e.vpn?.methods.timezoneMismatch === true, 3],
  [e => e.vpn?.methods.publicVPN === true, 4], [e => e.vpn?.methods.relay === true, 4], [e => e.tampering?.result === true, 8],
  [e => e.antiDetectBrowser?.result === true, 8], [e => e.virtualMachine?.result === true, 14], [e => e.developerTools?.result === true, 8],
  [e => e.privacySettings?.result === true, 6], [e => e.ipBlocklist?.details.emailSpam === true, 14], [e => e.ipBlocklist?.details.attackSource === true, 13],
  [e => e.tor?.result === true, 14], [e => e.proxy?.details?.proxyType === 'data_center', 14], [e => e.proxy?.details?.proxyType === 'residential', 6],
  [e => e.highActivity?.result === true, 6],
];
export const suspectScore = event => SUSPECT_WEIGHTS.reduce((sum, [fired, weight]) => sum + (fired(event) ? weight : 0), 0);

// Smart signals from the browser: its WebGL renderer, and the agent's checks (sent outside components; only canvasNoise changes
// a signal: see signalsFrom). null = cannot tell (no WebGL, an agent without checks).
const INPUT = ['moves', 'clicks', 'keys', 'touches', 'synthetic'];
export function browserSignals(components, checks) {
  checks = checks !== null && typeof checks === 'object' ? checks : {};
  const gl = components?.webGlBasics?.value;
  const apis = Array.isArray(checks.overridden) ? checks.overridden.filter(name => typeof name === 'string' && /^[\w.]{1,64}$/.test(name)).slice(0, 32) : null;
  return {
    virtualMachine: gl !== null && typeof gl === 'object' ? { result: [gl.rendererUnmasked, gl.renderer].some(text => typeof text === 'string' && VIRTUAL_GPU.test(text)) } : null,
    // A console.table that takes a millisecond is being rendered: DevTools are open, or an automation client listens to the
    // console (Playwright on Chromium and WebKit). 0 ms without either (measured on Edge 159 and Firefox 159).
    developerTools: Number.isFinite(checks.devtoolsMs) ? { result: checks.devtoolsMs >= 1 } : null,
    // A drawn canvas read back with other pixels: Brave Shields, Firefox resistFingerprinting (measured), Safari's advanced
    // fingerprinting protection; or no canvas at all.
    privacySettings: Number.isInteger(checks.canvasNoise) && checks.canvasNoise >= 0 ? { result: checks.canvasNoise > 0 } : null,
    // Browser APIs a script replaced (see the agent): spoofing extensions, stealth plugins, anti-detect browsers patched in JS.
    // ponytail: browsers patched in their engine pass; Fingerprint adds a model trained on its traffic.
    antiDetectBrowser: apis ? { result: apis.length > 0, apis } : null,
    // Not a Fingerprint signal (bot-management vendors use input): the agent's input counts since load(), see the agent.
    behavior: INPUT.every(key => Number.isSafeInteger(checks.input?.[key]) && checks.input[key] >= 0) ? Object.fromEntries(INPUT.map(key => [key, checks.input[key]])) : null,
  };
}
// Smart signals from the IP's lists and databases (see openGeo). Anonymous-IP flags: public_proxy counts as a data center
// proxy, residential_proxy as a residential one.
export function ipSignals(ipInfo) {
  const anonymous = ipInfo?.anonymous ?? null;
  const blocklist = ipInfo?.blocklist ?? null;
  const proxyType = anonymous?.includes('public_proxy') ? 'data_center' : anonymous?.includes('residential_proxy') ? 'residential' : null;
  return {
    tor: anonymous ? { result: anonymous.includes('tor_exit_node') } : null,
    proxy: anonymous ? { result: proxyType !== null, ...(proxyType && { details: { proxyType } }) } : null,
    ipBlocklist: blocklist ? { result: blocklist.length > 0, details: { emailSpam: blocklist.includes('email_spam'), attackSource: blocklist.includes('attack_source') } } : null,
  };
}

// Calls without a known stored visitor queue by IP prefix: two first visits arriving together must not both look up before
// either saves. Known visitors skip the queue and database lock because they need no lookup. The queue keeps waiting calls
// from holding pooled connections; locked() extends it across processes.
const queues = new Map();
export function identify(options) {
  const { store } = options;
  const key = ipPrefix(options.ip);
  const tokens = [options.cookieToken, ...(Array.isArray(options.body?.stored) ? options.body.stored : [])].filter(token => typeof token === 'string').slice(0, 5);
  const run = tokens.length ? storedVisitor(options).then(found => {
    if (found) return identifyNow({ ...options, stored: found });
    return queuedIdentify(options, store, key);
  }) : queuedIdentify(options, store, key);
  return run.then(async result => {
    // The visitor was deleted meanwhile (Postgres only: on SQLite nothing runs between the lookup and the save): identify the visit as one that came after.
    if (!result) return identify({ ...options, again: true });
    await result.committed;
    return { event: result.event, visitorToken: result.visitorToken };
  });
}

function queuedIdentify(options, store, key) {
  const run = (queues.get(key) ?? Promise.resolve()).then(() => store.locked ? store.locked(key, s => identifyNow({ ...options, store: s })) : identifyNow(options));
  const tail = run.catch(() => {});
  queues.set(key, tail);
  tail.then(() => { if (queues.get(key) === tail) queues.delete(key); });
  return run;
}

async function storedVisitor({ store, body, cookieToken, tokenSecret, oldTokenSecret }) {
  const tokens = [cookieToken, ...(Array.isArray(body?.stored) ? body.stored : [])].filter(token => typeof token === 'string').slice(0, 5);
  for (const token of tokens) {
    const id = verifyToken(token, tokenSecret) ?? (typeof oldTokenSecret === 'string' && oldTokenSecret ? verifyToken(token, oldTokenSecret) : null);
    // Tokens from before fuzzy ancestry was marked have no suffix and count as verified.
    const marked = id?.endsWith(FUZZY_MARK) ?? false;
    const candidateId = marked ? id.slice(0, -FUZZY_MARK.length) : id;
    const visitor = candidateId ? await store.visitor(candidateId) : null;
    if (visitor) return { visitorId: candidateId, visitor, fuzzyToken: marked };
  }
  return null;
}

// The store may be synchronous (SQLite) or return promises (Postgres); every call is awaited.
// highActivity: more events of the visitor in 24 hours than this flags it (Fingerprint flags its customer's top 2%); 0 = off.
// matchLinkedId: also look among the visits of the signed-in account (body.linkedId) on any network. The browser sends it, so such a match is not verified either.
// signals: hashed signals of a stored event, used by bench/live.mjs instead of hashing body.components.
async function identifyNow({ store, body, ip = null, userAgent = null, ja4 = null, http2 = null, headerOrder = null, ja4h = null, ja4t = null, ipInfo = null, tcp = null, cookieToken = null, tokenSecret, oldTokenSecret = null, fullUrl = false, now = Date.now(), threshold = THRESHOLD, wideThreshold = WIDE_THRESHOLD, candidateDays = 30, matchLinkedId = false, signals = null, highActivity = 100, webhookDue = null, stored = null, again = false }) {
  if (body === null || typeof body !== 'object' || Array.isArray(body) || body.components === null || typeof body.components !== 'object' || Array.isArray(body.components)) throw new TypeError('invalid body');
  signals ??= signalsFrom({ components: body.components, ja4, userAgent, http2, headerOrder, canvasNoise: body.checks?.canvasNoise });
  const prefix = ipPrefix(ip);
  const linkedId = typeof body.linkedId === 'string' ? body.linkedId.slice(0, 256) : null;
  let visitorId = stored?.visitorId ?? null, method, score, fuzzyToken = stored?.fuzzyToken ?? false, visitor = stored?.visitor ?? null;
  if (stored) {
    method = 'stored';
    score = 1;
  } else {
    const found = await storedVisitor({ store, body, cookieToken, tokenSecret, oldTokenSecret });
    if (found) {
      ({ visitorId, visitor, fuzzyToken } = found);
      method = 'stored';
      score = 1;
    }
  }
  // A body with `device` comes from an app (README, Apps). An app is never fuzzy-matched: every unit of a model sends the
  // same signals, and a device ID not seen before is another device. It runs no BotD, so missing BotD is no tampering there.
  // The MediaDrm ID wins over the Android ID: it outlives a factory reset, and an app keeps its visitorId when a sibling
  // app signed with the same key made another one first.
  const app = body.device != null, device = deviceKey(body.device, tokenSecret), android = deviceKey(body.device, tokenSecret, ['androidId']);
  if (!visitorId && device) {
    const oldDevice = oldTokenSecret ? deviceKey(body.device, oldTokenSecret) : null;
    const oldAndroid = oldTokenSecret ? deviceKey(body.device, oldTokenSecret, ['androidId']) : null;
    for (const key of [device, oldDevice, android, oldAndroid]) {
      if (!key) continue;
      visitorId = await store.deviceVisitor(key);
      if (visitorId) break;
    }
    if (visitorId) { method = 'device'; score = 1; }
  }
  let m = { visitorId: null, score: 0 };
  if (!visitorId) {
    if (!app && Object.keys(signals).filter(key => WEIGHTS[key] !== 0).length >= MIN_SIGNALS) {
      // Visitors from the same /24 (/64) match at `threshold`. Visitors sharing only the ASN or the JA4 are far more
      // numerous, so they must look almost identical (see bench/fpstalker.mjs). The best score that passes its bar wins.
      // Not for phones and tablets: every unit of a model looks the same (one GPU, font set and screen; iOS Safari skips
      // canvas and audio), so that would merge strangers with the same model on one carrier, or anywhere through the JA4
      // (one per OS and browser version). On one /24 of a carrier or office, strangers with the same model would merge;
      // phones behind one NAT address still do. They rely on the stored ID and their own network. Tablets showing the desktop
      // site send a desktop User-Agent with a touch screen: iPadOS Safari a Mac one (Macs report no touch points), Android
      // Chrome a Linux one (a Linux laptop with a touch screen counts too). Same-network computers return as long
      // as their events are kept; phones and other networks use 30 days. Other networks need canvas: Safari 17+ and Brave send none, so strangers
      // with one model would merge.
      const ua = userAgent ?? '', touchPoints = body.components.touchSupport?.value?.maxTouchPoints;
      const handheld = /Mobi|Android|iPhone|iPad|iPod/.test(ua) || (/Macintosh|X11; Linux/.test(ua) && Number.isFinite(touchPoints) && touchPoints > 0);
      const since = now - candidateDays * 86400000;
      // One account has a few devices, so its visits need only `threshold` on any network, for phones too. A linkedId with more
      // than 10 visitors is no single person's (a shared login, a constant), so it says nothing. 31 rows at 3 each show an 11th.
      const linked = matchLinkedId && linkedId ? await store.candidates({ linkedId, since: 0, perVisitor: 3, limit: 31 }) : [];
      const account = new Set(linked.map(candidate => candidate.visitorId)).size > 10 ? null : bestMatch(signals, linked, threshold, [], { recent: since });
      const { wideKey, heavyKey } = matchKeys(signals);
      const options = { ...(handheld && prefix?.includes('.') ? { ip } : { ipPrefix: prefix }), ja4: null, since: handheld ? since : 0, perVisitor: 3, heavyKey };
      const here = { recent: since, sameAddress: candidate => ip && candidate.ip ? prefix?.includes(':') || candidate.ip === ip : null };
      // Most returning visitors without a token are found here, so the 1,000-row scan is not needed.
      const alike = heavyKey ? bestMatch(signals, await store.candidates({ ...options, alike: 20 }), threshold, [], here) : null;
      let near = alike?.score === 1 ? alike : bestMatch(signals, await store.candidates(options), threshold, [], here);
      // The 3 newest visits of a visitor may all be from its other graphics card; the lookup above also finds the older ones.
      if (alike?.visitorId && alike.score > near.score) near = alike;
      m = near;
      if (!handheld && near.score < 1 && signals.canvas) {
        const wideCandidates = await store.candidates({ ipPrefix: null, ja4, asn: ipInfo?.asn ?? null, since, perVisitor: 3, heavyKey, wideKey });
        const wide = bestMatch(signals, wideCandidates, Math.max(threshold, wideThreshold), WIDE_GATES, { lone: !near.visitorId });
        // A closer candidate that missed its bar must not hide a match on this network.
        if ((wide.visitorId || !near.visitorId) && wide.score > near.score) m = wide;
      }
      if (account?.visitorId && (!m.visitorId || account.score >= m.score)) m = account;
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
  visitor ??= visitorId && method !== 'new' ? await store.visitor(visitorId) : null;
  // Found by its events or devices, but its row is gone: deleted a moment ago. Still so the second time: rows left without their visitor, which this visit writes again.
  if (method !== 'new' && !visitor && !again) return null;
  const verified = method !== 'fuzzy' && !fuzzyToken;
  const bot = detectBot(body.botd);
  const counts = await velocity(store, { visitorId, ip, country: ipInfo?.country ?? null, linkedId }, now);
  const daily = counts.events.intervals['24h'] ?? VELOCITY_LIMIT + 1;
  const event = {
    requestId: now + '.' + randomBytes(6).toString('base64url'),
    visitorId,
    visitorFound: method !== 'new',
    method,
    confidence: { score: Math.round(score * 1000) / 1000 },
    verified,
    timestamp: now,
    firstSeenAt: method === 'new' ? null : visitor?.firstSeen ?? null,
    lastSeenAt: method === 'new' ? null : visitor?.lastSeen ?? null,
    // When a visit with proof of the visitor (its token or device ID) last came from other hardware than the one before: a copied token, or
    // a changed machine. A time, not a flag of one visit: the thief's next visits show it too.
    hardwareChangedAt: verified && visitor?.hardware && otherHardware(signals, visitor.hardware) ? now : visitor?.hardwareChangedAt ?? null,
    ip: ip ?? null,
    ipPrefix: prefix,
    ja4: headerText(ja4),
    http2: headerText(http2),
    headerOrder: headerText(headerOrder),
    ja4h: ja4h ?? null,
    ja4t: ja4t ?? null,
    ipInfo: ipInfo ?? null,
    tcp: tcp ?? null,
    vpn: detectVpn(ipInfo, body.components.timezone?.value, now, userAgent, tcp),
    incognito: typeof body.incognito === 'boolean' ? body.incognito : null,
    userAgent: headerText(userAgent),
    // Only a verified visit ties a device ID to its visitor: with a token from a fuzzy match, the next visit with that ID alone would be verified.
    deviceKey: verified ? device : null,
    androidKey: verified ? android : null,
    // Queries and fragments carry reset and login tokens and e-mail addresses.
    url: typeof body.url === 'string' ? (fullUrl ? body.url : body.url.split(/[?#]/, 1)[0]).slice(0, 2048) : null,
    linkedId,
    tag: plainTag(body.tag),
    bot,
    tampering: checkTampering({ components: body.components, botd: body.botd, userAgent, ja4, http2, bot: app ? null : bot }),
    ...browserSignals(body.components, body.checks),
    ...ipSignals(ipInfo),
    velocity: counts,
    highActivity: highActivity > 0 ? (daily > highActivity ? { result: true, dailyRequests: daily } : { result: false }) : null,
    suspectScore: null,
    signals,
  };
  event.suspectScore = { result: suspectScore(event) };
  const saved = await store.saveEvent(event, webhookDue, visitor !== null);
  if (saved?.gone) return null;
  return { event, visitorToken: signToken(visitorId + (verified ? '' : FUZZY_MARK), tokenSecret), committed: saved?.committed };
}
