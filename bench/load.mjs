// Visits per second and latency of a real server process over HTTP, on a database filled first.
// Usage: node bench/load.mjs [--events 100000] [--postgres postgres://user:password@host:5432/db]
// SQLite: a file in the temporary folder, deleted after (about 3.3 KB per event). Postgres: a schema of its own, dropped after
// (a run that is killed leaves visitorprint_bench_*). The clients run on the same PC and take part of its speed; that speed changes
// between sessions, so measure two versions of the code in turns, some rounds each.
// The kinds of visits: with the token; without it; new; a known machine model on a new network; and from one /24 with 20,000
// visitors, with and without the token. "wrong" are answers with another visitorId than the token's or, without a token, the
// one of the visitor whose signals and address were sent; "-": the right one is not known.
import { hash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import pg from 'pg';
import { identify, ipPrefix, signToken } from '../src/identify.js';
import { signalsFrom } from '../src/match.js';
import { openPgStore, openStore } from '../src/store.js';

const fixture = JSON.parse(readFileSync(new URL('../test/fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const JA4 = 't13d1516h2_8daaf6152771_cca3cc876f32', SECRET = 'load';
const MODELS = 5000, CROWD = 20000, DAY = 86400000;
const KINDS = ['token', 'no token', 'new', 'known model, new network', 'crowded /24, token', 'crowded /24, no token'];
const short = text => hash('sha256', text).slice(0, 12);

// Visitor v: a machine of one of the models, with a screen and fonts of its own. The first CROWD visitors share one /24, every
// other one has a network of its own.
function bodyOf(v) {
  const model = v % MODELS, body = structuredClone(fixture);
  Object.assign(body.components, { canvas: { hash: short('canvas' + model) }, webGlExtensions: { hash: short('webgl' + model) }, audio: { value: model % 7 },
    hardwareConcurrency: { value: 4 + model % 4 * 4 }, screenResolution: { value: [1080, 1920 + v % 9] }, moreFonts: { value: ['font' + v % 997] } });
  delete body.botd.appVersion; // it names the fixture's Edge, the User-Agent below is Chrome's
  return body;
}
const ipOf = v => v < CROWD ? '9.9.9.' + (1 + v % 250) : `${20 + (v >> 16)}.${v >> 8 & 255}.${v & 255}.5`;
const idOf = v => hash('sha256', 'visitor' + v).slice(0, 20);

// One client thread: `connections` requests at a time for `ms`. Threads count from different `first` numbers, so no "new" visit repeats.
async function client({ port, connections, ms, kind, visitors, first }) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: connections }), took = [], stop = Date.now() + ms;
  let errors = 0, wrong = 0, next = first;
  const send = () => new Promise(done => {
    const i = next++, crowded = kind.startsWith('crowded'), v = crowded ? i % CROWD : CROWD + i * 7919 % (visitors - CROWD);
    const elsewhere = `${i >> 16 & 255}.${i >> 8 & 255}.${i & 255}`, body = bodyOf(kind === 'new' ? i : v);
    if (kind === 'new') body.components.canvas = { hash: short('new' + i) };
    const ip = kind === 'new' ? '150.' + elsewhere : kind === 'known model, new network' ? '151.' + elsewhere : ipOf(v);
    const token = kind === 'token' || kind === 'crowded /24, token', id = token || kind === 'no token' ? idOf(v) : null;
    const data = JSON.stringify(body), start = performance.now();
    const request = http.request({ host: '127.0.0.1', port, agent, method: 'POST', path: '/identify', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data),
      'user-agent': USER_AGENT, 'x-forwarded-for': ip, 'x-ja4': JA4, ...token && { cookie: '_fpv=' + signToken(id, SECRET) } } }, async response => {
      try {
        const text = (await response.toArray()).join('');
        took.push(performance.now() - start);
        if (response.statusCode !== 200) errors++;
        else if (id && JSON.parse(text).visitorId !== id) wrong++;
      } catch { errors++; }
      done();
    });
    request.on('error', () => { errors++; done(); });
    request.end(data);
  });
  await Promise.all(Array.from({ length: connections }, async () => { while (Date.now() < stop) await send(); }));
  agent.destroy();
  return { took, errors, wrong };
}

async function fill(store, events, visitors) {
  const memory = openStore(':memory:');
  const { event } = await identify({ store: memory, body: bodyOf(0), ip: '192.0.2.1', ja4: JA4, userAgent: USER_AGENT, tokenSecret: SECRET }).finally(() => memory.close());
  const start = Date.now() - 25 * DAY;
  for (let i = 0; i < events;) {
    const saved = [];
    for (; i < events && saved.length < 2000; i++) {
      const v = i % visitors, ip = ipOf(v), signals = signalsFrom({ components: bodyOf(v).components, ja4: JA4, userAgent: USER_AGENT });
      const result = store.saveEvent({ ...event, requestId: 'load' + i, visitorId: idOf(v), timestamp: start + Math.floor(25 * DAY * i / events), ip, ipPrefix: ipPrefix(ip), signals });
      saved.push(result.committed ?? result); // SQLite answers at once and commits together
    }
    await Promise.all(saved);
  }
}

async function measure(port, visitors) {
  let threads = 0;
  const run = async (kind, connections, workers, ms) => {
    const results = await Promise.all(Array.from({ length: workers }, async () => {
      const worker = new Worker(new URL(import.meta.url), { workerData: { port, connections: connections / workers, ms, kind, visitors, first: threads++ * 1e5 } });
      return (await once(worker, 'message'))[0];
    }));
    const took = results.flatMap(r => r.took).sort((a, b) => a - b), sum = key => results.reduce((n, r) => n + r[key], 0);
    const at = share => (took[Math.min(took.length - 1, Math.floor(took.length * share))] ?? NaN).toFixed(1).padStart(8);
    const known = kind.endsWith('token') && kind !== 'crowded /24, no token';
    console.log(kind.padEnd(26) + String(connections).padStart(11) + String(Math.round(took.length / ms * 1000)).padStart(10) + at(0.5) + at(0.95) + at(0.99) + at(1) + String(sum('errors')).padStart(8) + String(known ? sum('wrong') : '-').padStart(7));
  };
  console.log('visit'.padEnd(26) + 'connections  visits/s  ms p50     p95     p99     max  errors  wrong');
  for (const kind of KINDS) { await run(kind, 1, 1, 4000); await run(kind, 128, 4, 8000); }
}

async function main() {
  const { values: o } = parseArgs({ options: { events: { type: 'string', default: '100000' }, postgres: { type: 'string' } } });
  const events = Number(o.events), visitors = Math.max(CROWD * 2, Math.floor(events / 4));
  if (!(events >= visitors)) throw new Error('--events must be at least ' + CROWD * 2);
  const schema = 'visitorprint_bench_' + randomBytes(4).toString('hex');
  let folder, admin, server;
  try {
    let database, size = '';
    if (o.postgres) {
      const connection = new pg.Client({ connectionString: o.postgres });
      await connection.connect();
      admin = connection;
      await admin.query('CREATE SCHEMA ' + schema);
      database = o.postgres + (o.postgres.includes('?') ? '&' : '?') + 'options=' + encodeURIComponent('-c search_path=' + schema);
    } else database = join(folder = mkdtempSync(join(tmpdir(), 'visitorprint-bench-')), 'load.db');
    const store = o.postgres ? await openPgStore(database) : openStore(database), start = performance.now();
    try { await fill(store, events, visitors); } finally { await store.close(); }
    if (admin) await admin.query(`ANALYZE ${schema}.events`);
    else size = `, ${Math.round(statSync(database).size / events)} bytes per event`;
    console.log(`${o.postgres ? 'Postgres' : 'SQLite'}: ${events} events of ${visitors} visitors, filled in ${Math.round((performance.now() - start) / 1000)} s${size}`);
    // Only these variables: a DATABASE_URL or WEBHOOK_URL of this shell must not reach the server.
    server = spawn(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))], { stdio: ['ignore', 'pipe', 'inherit'], env: { TOKEN_SECRET: SECRET, API_KEY: SECRET, HOST: '127.0.0.1', PORT: '0',
      TRUST_PROXY: '1', JA4_HEADER: 'x-ja4', RATE_LIMIT: '0', DAILY_LIMIT: '0', HIGH_ACTIVITY: '0', [o.postgres ? 'DATABASE_URL' : 'DB_FILE']: database } });
    const [line] = await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw new Error('the server did not start'); })]);
    await measure(Number(/:(\d+)\s*$/.exec(line)[1]), visitors);
  } finally {
    if (server && server.exitCode === null) { server.kill(); await once(server, 'exit'); }
    if (admin) { await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`); await admin.end(); }
    if (folder) rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

if (!isMainThread) parentPort.postMessage(await client(workerData));
else if (import.meta.main) await main();
