#!/usr/bin/env node
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer, BlockList, isIP } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import { Duplex } from 'node:stream';
import { createHash, timingSafeEqual } from 'node:crypto';
import { brotliCompress, gzip } from 'node:zlib';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { setImmediate as yieldTurn } from 'node:timers/promises';
import { openStore, openPgStore } from './store.js';
import { identify, ipPrefix, plainTag } from './identify.js';
import { ja4 as getJa4 } from './ja4.js';
import { ja4h as getJa4h, synReader } from './ja4plus.js';
import { seal, signWebhook } from './seal.js';
import { openGeo, openP0f } from './network.js';

export { openStore, openPgStore, openGeo, openP0f };

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const require = createRequire(import.meta.url);
const DAY = 86400000;

// GET /events/search query → store.search() options, or the message of Fingerprint's 400 (Server API v3).
// ponytail: limit is capped at 100 per page; bot=good finds nothing (no list of good bots).
const BOOLEAN_FILTERS = {
  vpn: e => e.vpn?.result, virtual_machine: e => e.virtualMachine?.result, tampering: e => e.tampering?.result,
  anti_detect_browser: e => e.antiDetectBrowser?.result, incognito: e => e.incognito, privacy_settings: e => e.privacySettings?.result,
  ip_blocklist: e => e.ipBlocklist?.result, datacenter: e => e.ipInfo?.anonymous?.includes('hosting_provider'),
  developer_tools: e => e.developerTools?.result, proxy: e => e.proxy?.result, suspect: e => e.suspect,
};
const BOTS = { all: 'bad', good: 'good', bad: 'bad', none: 'notDetected' };
export function searchOptions(params, now = Date.now()) {
  const get = name => params.get(name);
  const integer = value => /^\d{1,15}$/.test(value ?? '') ? Number(value) : null;
  const limit = integer(get('limit'));
  if (!limit) return 'invalid limit';
  const options = { limit: Math.min(limit, 100), reverse: false };
  if (get('reverse') !== null) {
    if (!['true', 'false'].includes(get('reverse'))) return 'invalid reverse param';
    options.reverse = get('reverse') === 'true';
  }
  for (const [name, key] of [['start', 'start'], ['end', 'end']]) {
    if (get(name) === null) continue;
    if (integer(get(name)) === null) return 'invalid ' + name + ' time';
    options[key] = integer(get(name));
  }
  if (options.start === undefined && options.end === undefined) options.start = now - 7 * DAY;
  if (get('visitor_id') !== null) {
    if (!/^[\w.-]{1,64}$/.test(get('visitor_id'))) return 'invalid visitor id';
    options.visitorId = get('visitor_id');
  }
  if (get('linked_id') !== null) {
    if (get('linked_id').length > 256) return "linked_id can't be greater than 256 characters long";
    options.linkedId = get('linked_id');
  }
  const tests = [];
  if (get('ip_address') !== null) {
    // CIDR only, as Fingerprint; IPv4 events from a dual-stack socket are stored as ::ffff:a.b.c.d.
    const [address, bits] = get('ip_address').split('/');
    const family = 'ipv' + isIP(address);
    const range = new BlockList();
    try { range.addSubnet(address, Number(bits || NaN), family); } catch { return 'invalid ip address'; }
    tests.push(e => { const ip = String(e.ip).replace(/^::ffff:(?=\d+\.)/i, ''); return 'ipv' + isIP(ip) === family && range.check(ip, family); });
  }
  if (get('bot') !== null) {
    if (!BOTS[get('bot')]) return 'invalid bot type';
    tests.push(e => e.bot?.result === BOTS[get('bot')]);
  }
  for (const [name, value] of Object.entries(BOOLEAN_FILTERS)) {
    if (get(name) === null) continue;
    if (!['true', 'false'].includes(get(name))) return 'invalid ' + name;
    const want = get(name) === 'true';
    tests.push(e => value(e) === want); // events without the signal are left out
  }
  if (get('min_suspect_score') !== null) {
    const min = integer(get('min_suspect_score'));
    if (min === null) return 'invalid min_suspect_score';
    tests.push(e => (e.suspectScore?.result ?? -1) >= min);
  }
  if (get('pagination_key') !== null) {
    const [ts, id] = get('pagination_key').split('.').map(integer);
    if (ts === null || id === null || id === undefined) return 'invalid pagination key';
    options.after = [ts, id];
  }
  if (tests.length) options.match = e => tests.every(test => test(e));
  return options;
}

// Per IP (IPv6 per /64): at most `limit` identify calls per minute and `daily` (0: any number) per day, or one address could
// fill the disk. Returns 0, or the seconds to wait. In memory, per process.
// ponytail: fixed windows; several processes each allow the limits. Move it to the edge (or Redis) when scaled out.
export function rateLimiter(limit, daily = 0) {
  const minute = { start: 0, hits: new Map() }, day = { start: 0, hits: new Map() };
  return (ip, now = Date.now()) => {
    if (now - minute.start >= 60000) {
      // Only addresses above the daily limit's average per minute are remembered for the day, else every visitor's would be.
      // The minutes below it are not counted, so an address that mixes both can reach at most twice the limit.
      for (const [key, count] of daily ? minute.hits : []) if (count > daily / 1440) day.hits.set(key, (day.hits.get(key) ?? 0) + Math.min(count, limit));
      minute.hits.clear();
      minute.start = now;
    }
    if (now - day.start >= DAY) { day.hits.clear(); day.start = now; }
    const key = typeof ip === 'string' && isIP(ip) === 6 && !/^::ffff:/i.test(ip) ? ipPrefix(ip) ?? ip : ip;
    const count = (minute.hits.get(key) ?? 0) + 1;
    minute.hits.set(key, count);
    if (daily && (day.hits.get(key) ?? 0) + count > daily) return Math.ceil((day.start + DAY - now) / 1000);
    return count > limit ? 60 : 0;
  };
}

// Wait after each failed attempt; after the last delay's attempt, give up.
const WEBHOOK_DELAYS = [1000, 5000, 30000, 300000, 3600000];
// Longer than one 10 s attempt, so another process can take over after a crash.
const WEBHOOK_LEASE = 60000;
// Sent right after their visit, at most this many at once, so a receiver that hangs cannot use up the server's connections.
// ponytail: past it an event waits out its lease, then the timer sends it. Store it as due at once if bursts need to be faster.
const WEBHOOK_DIRECT = 100;
async function sendWebhook(store, { url, secret }, event, tries, closed) {
  let reason = null;
  try {
    const body = JSON.stringify(event);
    const signature = signWebhook(body, secret);
    // A redirect counts as a failure: following a 301, 302 or 303 would drop the event and ask with an empty GET.
    const response = await fetch(url, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/json', 'fpjs-event-signature': signature }, body, signal: AbortSignal.timeout(10000) });
    const status = response.status;
    await response.body?.cancel().catch(() => {});
    if (!response.ok) reason = 'HTTP ' + status;
  } catch (error) { reason = error.cause?.code ?? error.name; }
  const due = reason === null || tries >= WEBHOOK_DELAYS.length ? null : Date.now() + WEBHOOK_DELAYS[tries];
  try { await store.setWebhook(event.requestId, due); }
  catch (error) { if (!closed()) console.error('webhook: ' + error.message); return; }
  if (due === null && reason !== null) console.error('webhook: event ' + event.requestId + ' not delivered: ' + reason);
}

// A proxy may add the client's port to its X-Forwarded-For entry (Azure Application Gateway): 203.0.113.9:5000 or
// [2001:db8::1]:5000. It differs per connection, so it would hide the network and the rate limit.
const withoutPort = entry => entry.replace(/^(?:\[(.+)\]|([\d.]+))(?::\d+)?$/, '$1$2');

// Static files: brotli or gzip when the browser takes it, compressed once per version of each file and off the main thread
// (brotli's best level takes 0.1 s on fp.esm.js), with an ETag per version and coding, so a returning page costs a 304.
// ponytail: not minified (fp.esm.js: 127 KB, 31 KB with brotli, 14 KB minified as well); add a build step when the first
// load matters.
const COMPRESS = { br: promisify(brotliCompress), gzip: promisify(gzip) };
const packed = new Map();
function pack(file, identity) {
  const hash = createHash('sha256').update(identity).digest('base64url');
  if (packed.get(file)?.hash !== hash) packed.set(file, { hash, identity });
  return packed.get(file);
}
// The first of br and gzip that accept-encoding lists without q=0; null = send it as is.
function encoding(accept = '') {
  const accepted = String(accept).split(',').map(part => part.toLowerCase().split(';').map(value => value.trim())).filter(([, q]) => !/^q=0(\.0*)?$/.test(q ?? '')).map(([name]) => name);
  return ['br', 'gzip'].find(name => accepted.includes(name)) ?? null;
}

// The request's JSON body: { body }, { invalid: true }, or null once answered 413 (over max bytes).
async function readJson(req, max, json) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    // Answered before leaving the loop, which destroys the unread request and its socket.
    if (size > max) { json(413, { error: 'payload_too_large' }, { connection: 'close' }); return null; }
    chunks.push(chunk);
  }
  try { return { body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }; } catch { return { invalid: true }; }
}

// A JA4 header is read only from fingerproxy or when named (ja4Header): proxies pass on headers a client sends itself
// (through Cloudflare a client's own x-ja4 and cf-ja4 reached the server), so name only one the edge always overwrites.
// rateLimit (a minute), dailyLimit: high enough for an office behind one address, while one address cannot flood the store.
// highActivity: see identify().
// matchLinkedId: linkedId is the signed-in account, see identify().
// ja4plus: record JA4H and (Linux) JA4T, FoxIO License 1.1 (see src/ja4plus.js); only without a proxy, which sends its own.
export function createServer({ store, tokenSecret, apiKey, sealKey = null, webhook = null, tls = null, trustProxy = false, fingerproxy = false, ja4Header = fingerproxy ? 'x-ja4-fingerprint' : null, geo = null, p0f = null, cookieName = '_fpv', rateLimit = 600, dailyLimit = 50000, highActivity = undefined, ja4plus = false, oldTokenSecret = null, fullUrl = false, retentionDays = 90, matchLinkedId = false } = {}) {
  if (!store || !tokenSecret || !apiKey) throw new TypeError('store, tokenSecret and apiKey are required');
  // The value an older README showed: anyone can read it there, then the events, or sign visitor tokens.
  if ([tokenSecret, apiKey, oldTokenSecret].includes('change-me')) throw new TypeError('tokenSecret, oldTokenSecret and apiKey must be secrets of your own, not change-me');
  // Refused here: NaN or null would turn the rate limit or the retention off, and a wrong key would fail every visit.
  for (const [name, value] of Object.entries({ trustProxy, rateLimit, dailyLimit, highActivity, retentionDays })) {
    if (value !== undefined && !(typeof value === 'number' ? value >= 0 : name === 'trustProxy' && typeof value === 'boolean')) throw new TypeError(name + ' must be a number, 0 or more');
  }
  if (sealKey) { try { seal({}, sealKey); } catch { throw new TypeError('sealKey must be 32 bytes, or their base64'); } }
  if (webhook) {
    // fetch refuses these ('localhost:3000/hook' has the scheme localhost:), so no event would ever arrive.
    const { protocol, username, password } = URL.parse(webhook.url) ?? {};
    if (!/^https?:$/.test(protocol) || username || password) throw new TypeError('webhook needs an http:// or https:// url without a user name or password');
    if (!webhook.secret) throw new TypeError('webhook needs a secret');
  }
  const limiter = rateLimit > 0 ? rateLimiter(rateLimit, dailyLimit) : null;
  // Express semantics: a number is how many reverse proxies sit in front (each appends the address it saw to X-Forwarded-For,
  // so the client is that many entries from the right); true trusts the whole header (left-most entry, spoofable).
  const hops = trustProxy === true ? Infinity : Math.max(fingerproxy ? 1 : 0, Math.trunc(Number(trustProxy)) || 0);
  ja4Header = ja4Header ? ja4Header.toLowerCase() : null;
  ja4plus = ja4plus && !hops;
  const syn = ja4plus ? synReader() : null;
  const rawSockets = new Set();
  let closed = false;
  let webhookTick = false;
  let webhookDirect = 0;
  let retentionTick = false;
  const webhookTimer = webhook ? setInterval(async () => {
    if (webhookTick || closed) return;
    webhookTick = true;
    try {
      const due = await store.dueWebhooks(Date.now(), Date.now() + WEBHOOK_LEASE, 100);
      await Promise.all(due.map(({ event, tries }) => sendWebhook(store, webhook, event, tries, () => closed)));
    } catch (error) { if (!closed) console.error('webhook: ' + error.message); }
    finally { webhookTick = false; }
  }, 1000).unref() : null;
  const purge = async () => {
    if (retentionTick || closed) return;
    retentionTick = true;
    try {
      const now = Date.now();
      const cutoff = now - retentionDays * DAY;
      // The cookie lasts a year, so its visitor is remembered as long.
      const seen = now - Math.max(retentionDays, 365) * DAY;
      while (!closed && await store.deleteBefore(cutoff, seen) > 0) await yieldTurn();
    } catch (error) { if (!closed) console.error('retention: ' + error.message); }
    finally { retentionTick = false; }
  };
  const retentionTimer = retentionDays > 0 ? setInterval(purge, 3600000).unref() : null;
  if (retentionDays > 0) purge();
  // ponytail: poll once a second through a partial index, 100 at a time. Deliveries are at least once (a crash between receiver answer and setWebhook sends again); receivers drop a repeated requestId.
  // handler: for a Node backend to mount under a path of its own (Express: app.use('/fp', handler)), before any body parser.
  // There the backend's server owns the sockets: no JA4 or JA4T of its own (fingerproxy or ja4Header give JA4).
  const handler = async (req, res) => {
    const json = (status, value, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
      res.end(JSON.stringify(value));
    };
    try {
      let requestUrl;
      try { requestUrl = new URL(req.url, 'http://x'); } catch { json(400, { error: 'invalid_request', message: 'invalid path' }); return; }
      if (req.url.startsWith('//')) { json(400, { error: 'invalid_request', message: 'invalid path' }); return; }
      const pathname = requestUrl.pathname;
      // Uptime monitors and link checkers may ask with HEAD; Node leaves the body out.
      const get = req.method === 'GET' || req.method === 'HEAD';
      // For a container or an uptime monitor: 200 while the database answers, else the 500 below.
      if (get && pathname === '/health') { await store.visitor(''); json(200, { status: 'ok' }); return; }
      if (req.method === 'POST' && pathname === '/identify') {
        const forwarded = hops && typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',').map(value => value.trim()).filter(Boolean) : [];
        const ip = forwarded.length ? withoutPort(forwarded[Math.max(0, forwarded.length - hops)]) : (req.socket.fpRemoteAddress ?? req.socket.remoteAddress ?? null);
        const wait = limiter?.(ip);
        if (wait) { json(429, { error: 'too_many_requests' }, { 'retry-after': String(wait) }); return; }
        // Another site's form can post here, but never as JSON (that needs CORS): its token would set this visitor's cookie.
        if (!/^application\/json\s*(;|$)/i.test(req.headers['content-type'] ?? '')) { json(415, { error: 'unsupported_media_type' }); return; }
        const read = await readJson(req, 262144, json);
        if (!read) return;
        if (read.invalid) { json(400, { error: 'invalid_json' }); return; }
        const { body } = read;
        const edgeJa4 = hops && ja4Header && !req.socket.ja4 && typeof req.headers[ja4Header] === 'string' ? req.headers[ja4Header] : null;
        const ja4 = req.socket.ja4 ?? edgeJa4;
        // fingerproxy sets X-HTTP2-Fingerprint only on HTTP/2 and passes a client's own copy through on HTTP/1.1, so it counts
        // only when the client offered h2 first (fingerproxy then always speaks h2).
        const http2 = fingerproxy && edgeJa4?.slice(8, 10) === 'h2' && typeof req.headers['x-http2-fingerprint'] === 'string' ? req.headers['x-http2-fingerprint'] : null;
        // Header order as sent on our own socket; a proxy rewrites it (Go sorts headers), so none behind one.
        const headerOrder = hops ? null : req.rawHeaders.filter((_, i) => i % 2 === 0).map(name => name.toLowerCase()).filter(name => name !== 'cookie').join(',');
        const cookie = req.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(cookieName + '='));
        let cookieToken = null;
        if (cookie) { try { cookieToken = decodeURIComponent(cookie.slice(cookieName.length + 1)); } catch {} }
        const tcp = p0f ? await p0f(ip) : null;
        let result;
        const ja4h = ja4plus ? getJa4h(req) : null;
        const ja4t = req.socket.ja4t ?? null;
        try { result = await identify({ store, body, ip, userAgent: req.headers['user-agent'] ?? null, ja4, http2, headerOrder, ja4h, ja4t, ipInfo: geo ? geo(ip) : null, tcp, cookieToken, tokenSecret, oldTokenSecret, fullUrl, highActivity, matchLinkedId, webhookDue: webhook ? Date.now() + WEBHOOK_LEASE : null }); }
        catch (error) { if (error instanceof TypeError && error.message === 'invalid body') { json(400, { error: 'invalid_body' }); return; } throw error; }
        const response = { requestId: result.event.requestId, visitorId: result.event.visitorId, visitorFound: result.event.visitorFound, confidence: result.event.confidence, token: result.visitorToken };
        if (sealKey) response.sealedResult = seal(result.event, sealKey);
        // fingerproxy only serves TLS (yet reports X-Forwarded-Proto: http for HTTP/1.1 clients); other proxies say so themselves.
        const secure = req.socket.encrypted || fingerproxy || (hops > 0 && /(^|,)\s*https\s*$/i.test(String(req.headers['x-forwarded-proto'] ?? '')));
        const headers = { 'set-cookie': cookieName + '=' + encodeURIComponent(result.visitorToken) + '; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax' + (secure ? '; Secure' : '') };
        json(200, response, headers);
        if (webhook && webhookDirect < WEBHOOK_DIRECT) {
          webhookDirect++;
          sendWebhook(store, webhook, result.event, 0, () => closed).finally(() => { webhookDirect--; });
        }
        return;
      }
      const api = /^\/(events|visitors)\/(.+)$/.exec(pathname);
      if (api && ['GET', 'PUT', 'DELETE'].includes(req.method)) {
        const supplied = req.headers['auth-api-key'];
        const actual = Buffer.from(typeof supplied === 'string' ? supplied : '');
        const expected = Buffer.from(apiKey);
        if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) { json(403, { error: 'forbidden' }); return; }
        const [, kind, rawId] = api;
        let id;
        try { id = decodeURIComponent(rawId); } catch {}
        // No ID holds a NUL, and Postgres refuses it in a query.
        if (id === undefined || id.includes('\0')) { json(400, { error: 'invalid_request', message: 'invalid path' }); return; }
        const params = requestUrl.searchParams;
        const route = req.method + ' ' + kind + (kind === 'events' && rawId === 'search' ? ' search' : '');
        if (route === 'GET events search') {
          const options = searchOptions(params);
          if (typeof options === 'string') { json(400, { error: 'invalid_request', message: options }); return; }
          const { events, next } = await store.search(options);
          json(200, next ? { events, paginationKey: next.join('.') } : { events });
        } else if (route === 'GET events') {
          const event = await store.getEvent(id);
          if (!event) json(404, { error: 'not_found' }); else json(200, event);
        } else if (route === 'PUT events') {
          const read = await readJson(req, 32768, json);
          if (!read) return;
          const { body } = read;
          const change = {};
          let valid = body !== null && typeof body === 'object' && !Array.isArray(body) && Object.keys(body).length > 0;
          for (const [key, value] of valid ? Object.entries(body) : []) {
            if (key === 'linkedId' && typeof value === 'string' && value.length <= 256) change.linkedId = value;
            else if (key === 'tag' && plainTag(value)) change.tag = value;
            else if (key === 'suspect' && typeof value === 'boolean') change.suspect = value;
            else valid = false;
          }
          if (!valid) { json(400, { error: 'invalid_request', message: 'request body is not valid' }); return; }
          // Like Fingerprint, events older than 10 days cannot be changed.
          const event = await store.getEvent(id);
          if (!event || event.timestamp < Date.now() - 10 * DAY) { json(404, { error: 'not_found' }); return; }
          await store.updateEvent(id, change);
          json(200, {});
        } else if (route === 'DELETE visitors') {
          // Events, devices and the visitor go; its stored tokens then name no visitor.
          while (await store.trimVisitor?.(id) > 0) await yieldTurn();
          if (await store.deleteVisitor(id) > 0) json(200, {}); else json(404, { error: 'not_found' });
        } else if (route === 'GET visitors') {
          const rawLimit = params.get('limit');
          const parsed = rawLimit === null ? 50 : parseInt(rawLimit, 10);
          const limit = Number.isNaN(parsed) ? 50 : Math.max(1, Math.min(500, parsed));
          json(200, { visitorId: id, visits: await store.visits(id, { limit }) });
        } else json(404, { error: 'not_found' });
        return;
      }
      const staticFiles = { '/': [join(root, 'public', 'index.html'), 'text/html; charset=utf-8'], '/agent.js': [join(root, 'public', 'agent.js'), 'text/javascript; charset=utf-8'], '/frame.html': [join(root, 'public', 'frame.html'), 'text/html; charset=utf-8'] };
      if (pathname === '/fp.esm.js' || pathname === '/botd.esm.js') {
        const pkg = pathname === '/fp.esm.js' ? '@fingerprintjs/fingerprintjs' : '@fingerprintjs/botd';
        const main = require.resolve(pkg);
        staticFiles[pathname] = [join(dirname(main), pathname.slice(1)), 'text/javascript; charset=utf-8'];
      }
      if (get && staticFiles[pathname]) {
        try {
          const [file, type] = staticFiles[pathname];
          const entry = pack(file, await readFile(file));
          const coding = encoding(req.headers['accept-encoding']);
          const etag = '"' + entry.hash + (coding ? '-' + coding : '') + '"';
          const headers = { 'content-type': type, 'cache-control': 'no-cache', etag, vary: 'accept-encoding' };
          const ifNoneMatch = String(req.headers['if-none-match'] ?? '').split(',').map(tag => tag.trim().replace(/^W\//, ''));
          if (ifNoneMatch.includes(etag) || ifNoneMatch.includes('*')) { res.writeHead(304, headers); res.end(); return; }
          const body = coding ? await (entry[coding] ??= COMPRESS[coding](entry.identity)) : entry.identity;
          res.writeHead(200, coding ? { ...headers, 'content-encoding': coding } : headers);
          res.end(body);
        } catch (error) { if (error.code === 'ENOENT') json(404, { error: 'not_found' }); else throw error; }
        return;
      }
      json(404, { error: 'not_found' });
    } catch (error) {
      // A client that left in the middle of its request is no error of the server. The query is left out: it may hold a linkedId.
      if (req.complete || !req.destroyed) console.error(req.method + ' ' + req.url.split('?', 1)[0] + ': ' + (error?.stack ?? error));
      if (!res.headersSent) json(500, { error: 'internal' }); else res.destroy();
    }
  };
  // Node waits 5 minutes for a whole request: one address could keep 3,000 unfinished bodies of 256 KB in memory (1 GB measured).
  const server = createHttpServer({ requestTimeout: 30000, connectionsCheckingInterval: 5000 }, handler);
  server.on('clientError', (error, socket) => socket.destroy());
  if (syn && !tls) server.on('connection', socket => { socket.ja4t = syn.read(socket); });
  let front = null;
  if (tls) {
    const context = createSecureContext({ key: tls.key, cert: tls.cert });
    front = createNetServer(sock => {
      const ja4t = syn?.read(sock) ?? null;
      rawSockets.add(sock);
      // The whole ClientHello within 10 s, however slowly it drips in; from then on the HTTP server's timeouts count.
      const late = setTimeout(() => sock.destroy(), 10000);
      sock.on('close', () => { clearTimeout(late); rawSockets.delete(sock); });
      sock.on('error', () => sock.destroy());
      let chunks = [];
      let length = 0, need = 5;
      const onData = chunk => {
        chunks.push(chunk);
        length += chunk.length;
        if (chunks[0][0] !== 0x16 || length > 16389) { sock.destroy(); return; }
        // Joined twice at most, for the record's length and for the record: one that drips in byte by byte costs no more.
        if (length < need) return;
        const first = Buffer.concat(chunks, length);
        need = 5 + first.readUInt16BE(3);
        if (length < need) return;
        sock.removeListener('data', onData);
        clearTimeout(late);
        sock.pause();
        const record = first.subarray(0, need);
        const rest = first.subarray(record.length);
        const d = new Duplex({ read() { sock.resume(); }, write(c, e, cb) { sock.write(c, e, cb); }, final(cb) { sock.end(); cb(); }, destroy(err, cb) { sock.destroy(); cb(err); } });
        d.push(record);
        if (rest.length) d.push(rest);
        sock.on('data', c => { if (!d.push(c)) sock.pause(); });
        sock.on('end', () => d.push(null));
        sock.on('close', () => d.destroy());
        const t = new TLSSocket(d, { isServer: true, secureContext: context, ALPNProtocols: ['http/1.1'] });
        t.ja4 = getJa4(record);
        t.ja4t = ja4t;
        t.fpRemoteAddress = sock.remoteAddress;
        t.on('error', () => t.destroy());
        server.emit('connection', t);
      };
      sock.on('data', onData);
    });
  }
  return {
    server,
    handler,
    listen(port = 0, host = '127.0.0.1') {
      const listener = front ?? server;
      return new Promise((resolve, reject) => {
        listener.once('error', reject);
        listener.listen(port, host, () => {
          listener.removeListener('error', reject);
          syn?.save(listener);
          // The HTTP server checks headersTimeout and requestTimeout only once it listens itself; behind front it never does.
          if (front) server.emit('listening');
          const address = listener.address();
          const displayHost = host.includes(':') ? '[' + host + ']' : host;
          resolve({ port: address.port, url: (tls ? 'https' : 'http') + '://' + displayHost + ':' + address.port });
        });
      });
    },
    close() {
      closed = true;
      if (webhookTimer) clearInterval(webhookTimer);
      if (retentionTimer) clearInterval(retentionTimer);
      for (const socket of rawSockets) socket.destroy();
      server.closeAllConnections();
      if (front) server.close(); // stops those checks
      const listener = front ?? server;
      return new Promise(resolve => {
        if (!listener.listening) { resolve(); return; }
        listener.close(() => resolve());
      });
    },
  };
}

// The command (npx visitorprint, node src/server.js). In a function, not top-level await, so a CommonJS backend can require() this
// module.
async function main() {
  const { env } = process;
  // Half a pair would mean plain HTTP or no webhook, and FULL_URL=true would mean off, all without a word.
  for (const [a, b] of [['TLS_KEY', 'TLS_CERT'], ['WEBHOOK_URL', 'WEBHOOK_SECRET']]) if (!env[a] !== !env[b]) throw new Error(a + ' and ' + b + ' go together');
  for (const name of ['FINGERPROXY', 'JA4PLUS', 'FULL_URL', 'MATCH_LINKED_ID']) if (!['1', '0', '', undefined].includes(env[name])) throw new Error(name + ' must be 1 or 0');
  const tls = process.env.TLS_KEY && process.env.TLS_CERT ? { key: await readFile(process.env.TLS_KEY), cert: await readFile(process.env.TLS_CERT) } : null;
  if (!process.env.TOKEN_SECRET || !process.env.API_KEY) {
    console.error('TOKEN_SECRET and API_KEY are required');
    process.exit(1);
  }
  const store = process.env.DATABASE_URL ? await openPgStore(process.env.DATABASE_URL) : openStore(process.env.DB_FILE || 'visitorprint.db');
  // IP_LISTS=tor_exit_node=tor.txt,anonymous_vpn=vpn.txt,hosting_provider=datacenter.txt,relay=relay.csv
  const lists = Object.fromEntries((process.env.IP_LISTS ?? '').split(',').filter(Boolean).map(pair => pair.split(/=(.*)/s, 2)));
  const geo = process.env.GEO_DB || process.env.IP_LISTS ? openGeo(process.env.GEO_DB?.split(',') ?? [], lists) : null;
  const p0f = process.env.P0F_SOCKET ? openP0f(process.env.P0F_SOCKET) : null;
  const app = createServer({ store, tokenSecret: process.env.TOKEN_SECRET, apiKey: process.env.API_KEY, sealKey: process.env.SEAL_KEY ?? null, webhook: process.env.WEBHOOK_URL && process.env.WEBHOOK_SECRET ? { url: process.env.WEBHOOK_URL, secret: process.env.WEBHOOK_SECRET } : null, tls, trustProxy: Number(process.env.TRUST_PROXY ?? 0), fingerproxy: process.env.FINGERPROXY === '1', ja4Header: process.env.JA4_HEADER || undefined, geo, p0f,
    rateLimit: process.env.RATE_LIMIT ? Number(process.env.RATE_LIMIT) : undefined, dailyLimit: process.env.DAILY_LIMIT ? Number(process.env.DAILY_LIMIT) : undefined, highActivity: process.env.HIGH_ACTIVITY ? Number(process.env.HIGH_ACTIVITY) : undefined, ja4plus: process.env.JA4PLUS === '1',
    oldTokenSecret: process.env.TOKEN_SECRET_OLD || null, fullUrl: process.env.FULL_URL === '1', retentionDays: process.env.RETENTION_DAYS ? Number(process.env.RETENTION_DAYS) : undefined, matchLinkedId: process.env.MATCH_LINKED_ID === '1' });
  const { url } = await app.listen(Number(process.env.PORT || (tls ? 8443 : 8080)), process.env.HOST ?? '0.0.0.0');
  console.log('visitorprint listening on ' + url);
  // docker stop sends SIGTERM, which Node as a container's first process ignores without a handler.
  // ponytail: a request still running is cut off; wait for it here if deploys lose visits.
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, async () => { await app.close(); await store.close(); process.exit(); });
}

if (import.meta.main) main().catch(error => { console.error('visitorprint: ' + error.message); process.exit(1); });
