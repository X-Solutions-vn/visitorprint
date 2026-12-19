import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import { Duplex } from 'node:stream';
import { timingSafeEqual } from 'node:crypto';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { openStore, openPgStore } from './store.js';
import { identify } from './identify.js';
import { ja4 as getJa4 } from './ja4.js';
import { seal, signWebhook } from './seal.js';
import { openGeo, openP0f } from './network.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const require = createRequire(import.meta.url);

// A JA4 header is read only from fingerproxy or when named (ja4Header): proxies pass on headers a client sends itself
// (through Cloudflare a client's own x-ja4 and cf-ja4 reached the server), so name only one the edge always overwrites.
export function createServer({ store, tokenSecret, apiKey, sealKey = null, webhook = null, tls = null, trustProxy = false, fingerproxy = false, ja4Header = fingerproxy ? 'x-ja4-fingerprint' : null, geo = null, p0f = null, cookieName = '_fpv' } = {}) {
  if (!store || !tokenSecret || !apiKey) throw new TypeError('store, tokenSecret and apiKey are required');
  // Express semantics: a number is how many reverse proxies sit in front (each appends the address it saw to X-Forwarded-For,
  // so the client is that many entries from the right); true trusts the whole header (left-most entry, spoofable).
  const hops = trustProxy === true ? Infinity : Math.max(fingerproxy ? 1 : 0, Math.trunc(Number(trustProxy)) || 0);
  ja4Header = ja4Header ? ja4Header.toLowerCase() : null;
  const rawSockets = new Set();
  const server = createHttpServer(async (req, res) => {
    const json = (status, value, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
      res.end(JSON.stringify(value));
    };
    try {
      const pathname = new URL(req.url, 'http://x').pathname;
      if (req.method === 'POST' && pathname === '/identify') {
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 262144) {
            json(413, { error: 'payload_too_large' }, { connection: 'close' });
            req.destroy();
            return;
          }
          chunks.push(chunk);
        }
        let body;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
        catch { json(400, { error: 'invalid_json' }); return; }
        const forwarded = hops && typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',').map(value => value.trim()).filter(Boolean) : [];
        const ip = forwarded.length ? forwarded[Math.max(0, forwarded.length - hops)] : (req.socket.fpRemoteAddress ?? req.socket.remoteAddress ?? null);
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
        try { result = await identify({ store, body, ip, userAgent: req.headers['user-agent'] ?? null, ja4, http2, headerOrder, ipInfo: geo ? geo(ip) : null, tcp, cookieToken, tokenSecret }); }
        catch (error) { if (error instanceof TypeError) { json(400, { error: 'invalid_body' }); return; } throw error; }
        const response = { requestId: result.event.requestId, visitorId: result.event.visitorId, visitorFound: result.event.visitorFound, confidence: result.event.confidence, token: result.visitorToken };
        if (sealKey) response.sealedResult = seal(result.event, sealKey);
        // fingerproxy only serves TLS (yet reports X-Forwarded-Proto: http for HTTP/1.1 clients); other proxies say so themselves.
        const secure = tls || fingerproxy || (hops > 0 && /(^|,)\s*https\s*$/i.test(String(req.headers['x-forwarded-proto'] ?? '')));
        const headers = { 'set-cookie': cookieName + '=' + encodeURIComponent(result.visitorToken) + '; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax' + (secure ? '; Secure' : '') };
        json(200, response, headers);
        if (webhook) {
          const b = JSON.stringify(result.event);
          fetch(webhook.url, { method: 'POST', headers: { 'content-type': 'application/json', 'fpjs-event-signature': signWebhook(b, webhook.secret) }, body: b }).catch(() => {});
        }
        return;
      }
      const matchEvent = req.method === 'GET' && /^\/events\/(.+)$/.exec(pathname);
      const matchVisitor = req.method === 'GET' && /^\/visitors\/(.+)$/.exec(pathname);
      if (matchEvent || matchVisitor) {
        const supplied = req.headers['auth-api-key'];
        const actual = Buffer.from(typeof supplied === 'string' ? supplied : '');
        const expected = Buffer.from(apiKey);
        if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) { json(403, { error: 'forbidden' }); return; }
        if (matchEvent) {
          const event = await store.getEvent(decodeURIComponent(matchEvent[1]));
          if (!event) json(404, { error: 'not_found' }); else json(200, event);
          return;
        }
        const visitorId = decodeURIComponent(matchVisitor[1]);
        const rawLimit = new URL(req.url, 'http://x').searchParams.get('limit');
        const parsed = rawLimit === null ? 50 : parseInt(rawLimit, 10);
        const limit = Number.isNaN(parsed) ? 50 : Math.max(1, Math.min(500, parsed));
        json(200, { visitorId, visits: await store.visits(visitorId, { limit }) });
        return;
      }
      const staticFiles = { '/': [join(root, 'public', 'index.html'), 'text/html; charset=utf-8'], '/agent.js': [join(root, 'public', 'agent.js'), 'text/javascript; charset=utf-8'], '/frame.html': [join(root, 'public', 'frame.html'), 'text/html; charset=utf-8'] };
      if (pathname === '/fp.esm.js' || pathname === '/botd.esm.js') {
        const pkg = pathname === '/fp.esm.js' ? '@fingerprintjs/fingerprintjs' : '@fingerprintjs/botd';
        const main = require.resolve(pkg);
        staticFiles[pathname] = [join(dirname(main), pathname.slice(1)), 'text/javascript; charset=utf-8'];
      }
      if (req.method === 'GET' && staticFiles[pathname]) {
        try {
          const data = await readFile(staticFiles[pathname][0]);
          res.writeHead(200, { 'content-type': staticFiles[pathname][1], 'cache-control': 'no-cache' });
          res.end(data);
        } catch (error) { if (error.code === 'ENOENT') json(404, { error: 'not_found' }); else throw error; }
        return;
      }
      json(404, { error: 'not_found' });
    } catch {
      if (!res.headersSent) json(500, { error: 'internal' }); else res.destroy();
    }
  });
  server.on('clientError', (error, socket) => socket.destroy());
  let front = null;
  if (tls) {
    const context = createSecureContext({ key: tls.key, cert: tls.cert });
    front = createNetServer(sock => {
      rawSockets.add(sock);
      sock.on('close', () => rawSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.setTimeout(10000, () => sock.destroy());
      let chunks = [];
      let length = 0;
      const onData = chunk => {
        chunks.push(chunk);
        length += chunk.length;
        const first = Buffer.concat(chunks, length);
        if (first[0] !== 0x16 || length > 16389) { sock.destroy(); return; }
        if (length < 5 || length < 5 + first.readUInt16BE(3)) return;
        sock.removeListener('data', onData);
        sock.setTimeout(0);
        sock.pause();
        const record = first.subarray(0, 5 + first.readUInt16BE(3));
        const rest = first.subarray(record.length);
        const d = new Duplex({ read() { sock.resume(); }, write(c, e, cb) { sock.write(c, e, cb); }, final(cb) { sock.end(); cb(); }, destroy(err, cb) { sock.destroy(); cb(err); } });
        d.push(record);
        if (rest.length) d.push(rest);
        sock.on('data', c => { if (!d.push(c)) sock.pause(); });
        sock.on('end', () => d.push(null));
        sock.on('close', () => d.destroy());
        const t = new TLSSocket(d, { isServer: true, secureContext: context, ALPNProtocols: ['http/1.1'] });
        t.ja4 = getJa4(record);
        t.fpRemoteAddress = sock.remoteAddress;
        t.on('error', () => t.destroy());
        server.emit('connection', t);
      };
      sock.on('data', onData);
    });
  }
  return {
    server,
    listen(port = 0, host = '127.0.0.1') {
      const listener = front ?? server;
      return new Promise((resolve, reject) => {
        listener.once('error', reject);
        listener.listen(port, host, () => {
          listener.removeListener('error', reject);
          const address = listener.address();
          const displayHost = host.includes(':') ? '[' + host + ']' : host;
          resolve({ port: address.port, url: (tls ? 'https' : 'http') + '://' + displayHost + ':' + address.port });
        });
      });
    },
    close() {
      for (const socket of rawSockets) socket.destroy();
      server.closeAllConnections();
      const listener = front ?? server;
      return new Promise(resolve => {
        if (!listener.listening) { resolve(); return; }
        listener.close(() => resolve());
      });
    },
  };
}

if (import.meta.main) {
  const tls = process.env.TLS_KEY && process.env.TLS_CERT ? { key: await readFile(process.env.TLS_KEY), cert: await readFile(process.env.TLS_CERT) } : null;
  if (!process.env.TOKEN_SECRET || !process.env.API_KEY) {
    console.error('TOKEN_SECRET and API_KEY are required');
    process.exit(1);
  }
  const store = process.env.DATABASE_URL ? await openPgStore(process.env.DATABASE_URL) : openStore(process.env.DB_FILE ?? 'visitorprint.db');
  // IP_LISTS=tor_exit_node=tor.txt,anonymous_vpn=vpn.txt,hosting_provider=datacenter.txt,relay=relay.csv
  const lists = Object.fromEntries((process.env.IP_LISTS ?? '').split(',').filter(Boolean).map(pair => pair.split(/=(.*)/s, 2)));
  const geo = process.env.GEO_DB || process.env.IP_LISTS ? openGeo(process.env.GEO_DB?.split(',') ?? [], lists) : null;
  const p0f = process.env.P0F_SOCKET ? openP0f(process.env.P0F_SOCKET) : null;
  const app = createServer({ store, tokenSecret: process.env.TOKEN_SECRET, apiKey: process.env.API_KEY, sealKey: process.env.SEAL_KEY ?? null, webhook: process.env.WEBHOOK_URL && process.env.WEBHOOK_SECRET ? { url: process.env.WEBHOOK_URL, secret: process.env.WEBHOOK_SECRET } : null, tls, trustProxy: Number(process.env.TRUST_PROXY ?? 0), fingerproxy: process.env.FINGERPROXY === '1', ja4Header: process.env.JA4_HEADER || undefined, geo, p0f });
  const { url } = await app.listen(Number(process.env.PORT ?? (tls ? 8443 : 8080)), process.env.HOST ?? '0.0.0.0');
  console.log('visitorprint listening on ' + url);
}
