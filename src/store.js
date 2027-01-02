import { DatabaseSync } from 'node:sqlite';
import { hash } from 'node:crypto';
import pg from 'pg';
import { ja4Stable } from './ja4.js';
import { matchKeys, hardwareOf } from './match.js';

// Three tables and one set of queries for SQLite (the default: one file, synchronous calls) and Postgres (several server
// processes can share it; its calls return promises, which identify() and the server await). Written with $n placeholders;
// SQLite gets ?n. Opening a table from an older version adds the columns it lacks.
// ponytail: older events lack lookup columns (ip, linked_id, country, wide_key, heavy_key), so they are candidates only on their own /24, count in velocity
// and search only by visitor and time, and apps find them by Android ID only if that column exists.
// A pending delivery lives with its event: one INSERT saves both, and deleting a visitor deletes it too. webhook_due is the
// next send time in ms (NULL means none); webhook_tries is attempts so far (NULL means zero).
const TABLE = id => `CREATE TABLE IF NOT EXISTS events (id ${id}, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL);`;
// A token or device ID must still name its visitor after events are purged; these tables hold no IP or URL.
// hardware: hashes of the visitor's last hardware signals (hardwareOf), hardware_changed: see event.hardwareChangedAt.
// devices holds both key kinds: the kind is inside the HMAC, so they cannot collide.
const VISITORS = 'CREATE TABLE IF NOT EXISTS visitors (visitor_id TEXT PRIMARY KEY, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, hardware TEXT, hardware_changed BIGINT);';
const DEVICES = 'CREATE TABLE IF NOT EXISTS devices (device_key TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, last_seen BIGINT NOT NULL); CREATE INDEX IF NOT EXISTS devices_visitor_id ON devices (visitor_id);';
const PURGE_BATCH = 50;
const CANDIDATE_SCAN = 1000;
const SIGNAL_CACHE = 5000;
const REPEAT_CACHE = 100000;
// An unchanged visit adds nothing to candidate search: the visitor's indexed event from the last day has same keys, so its search columns are NULL and partial indexes are not written.
// ponytail: this cache is per process; a visitor without a token ranks by its last indexed visit, up to a day older than its last visit.
const repeats = () => {
  const indexed = new Map();
  let purged = -Infinity;
  return {
    is(e) {
      const key = hash('sha256', JSON.stringify([e.ip ?? null, e.ipPrefix ?? null, e.ipInfo?.asn ?? null, ja4Stable(e.ja4 ?? null), e.signals ?? null]), 'base64').slice(0, 16);
      const last = indexed.get(e.visitorId);
      if (last?.key === key && last.ts >= purged && e.timestamp >= last.ts && e.timestamp - last.ts < 86400000) return true;
      indexed.delete(e.visitorId);
      indexed.set(e.visitorId, { key, ts: e.timestamp });
      if (indexed.size > REPEAT_CACHE) indexed.delete(indexed.keys().next().value);
      return false;
    },
    forget(visitorId) { indexed.delete(visitorId); },
    purge(ts) { purged = Math.max(purged, ts); },
    clear() { indexed.clear(); },
  };
};
// ponytail: one cache per process; signals deleted by another Postgres process stay until pushed out, but rows always come from the database.
const cacheSignals = (cache, id, visitorId, { signals, ip = null }) => {
  cache.delete(id);
  cache.set(id, { visitorId, signals, ip });
  if (cache.size > SIGNAL_CACHE) cache.delete(cache.keys().next().value);
};
const COLUMNS = ['wide_key TEXT', 'heavy_key TEXT', 'ip TEXT', 'linked_id TEXT', 'country TEXT', 'device_key TEXT', 'android_key TEXT', 'webhook_due BIGINT', 'webhook_tries INTEGER'];
const VISITOR_COLUMNS = ['hardware TEXT', 'hardware_changed BIGINT'];
const addColumns = (have, ifNotExists = '', table = 'events', columns = COLUMNS) => columns.filter(column => !have.includes(column.split(' ')[0])).map(column => `ALTER TABLE ${table} ADD COLUMN ${ifNotExists}${column};`).join('');
const INDEXES = 'CREATE INDEX IF NOT EXISTS events_by_visitor ON events (visitor_id, ts, ip, country, linked_id);' +
  'CREATE INDEX IF NOT EXISTS events_by_linked ON events (linked_id, ts, ip, visitor_id) WHERE linked_id IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_ip ON events (ip, ts, visitor_id, heavy_key);' +
  'CREATE INDEX IF NOT EXISTS events_by_ip_heavy ON events (ip, heavy_key, ts, visitor_id) WHERE heavy_key IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_prefix ON events (ip_prefix, ts, visitor_id, heavy_key) WHERE ip_prefix IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_prefix_heavy ON events (ip_prefix, heavy_key, ts, visitor_id) WHERE heavy_key IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_heavy_asn ON events (heavy_key, asn, ts, visitor_id, ja4) WHERE heavy_key IS NOT NULL AND asn IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_heavy_ja4 ON events (heavy_key, ja4, ts, visitor_id, asn) WHERE heavy_key IS NOT NULL AND ja4 IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_wide_asn ON events (wide_key, asn, ts, visitor_id, ja4, heavy_key) WHERE wide_key IS NOT NULL AND asn IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_by_wide_ja4 ON events (wide_key, ja4, ts, visitor_id, asn, heavy_key) WHERE wide_key IS NOT NULL AND ja4 IS NOT NULL;' +
  'CREATE INDEX IF NOT EXISTS events_ts ON events (ts);' +
  'CREATE INDEX IF NOT EXISTS events_webhook_due ON events (webhook_due) WHERE webhook_due IS NOT NULL;' +
  ['visitor_id', 'ip_prefix', 'ja4', 'asn', 'wide_key', 'ip', 'linked_id'].map(column => `DROP INDEX IF EXISTS events_${column}_ts;`).join('') +
  'DROP INDEX IF EXISTS events_by_heavy; DROP INDEX IF EXISTS events_by_wide;';

// Scan indexed keys, bounded to newest events; JavaScript ranks rows before fetching signals.
// On a /24 with 100,000 events the window query and join took 4.0 ms, the scans ranked here 0.6 ms.
// ponytail: a returning visitor whose heavy signals changed is found only among newest 1000 events of its network.
const candidateQuery = ({ ip = null, ipPrefix = null, ja4 = null, asn = null, linkedId = null, since, limit = 500, perVisitor = 1, heavyKey = null, wideKey = null, alike = 0 }) => {
  const networkColumn = ip != null ? 'ip' : 'ip_prefix';
  const network = ip != null ? column(ip) : ipPrefix;
  const keys = { ip: ip != null, ipPrefix: ip == null && ipPrefix != null, asn: asn != null, ja4: ja4 != null, heavyKey: heavyKey != null, wideKey: wideKey != null };
  if (network == null && asn == null && ja4 == null && linkedId == null) return null;
  const scans = [];
  const scan = (extra, scanLimit = CANDIDATE_SCAN, only = null) => {
    const args = [];
    const bind = value => '$' + args.push(value);
    const conditions = [];
    if (keys.ip || keys.ipPrefix) conditions.push(`${networkColumn} = ${bind(column(network))}`);
    if (keys.asn && only !== 'ja4') conditions.push(`asn = ${bind(asn)}`);
    if (keys.ja4 && only !== 'asn') conditions.push(`ja4 = ${bind(ja4Stable(ja4))}`);
    if (linkedId != null) conditions.push(`linked_id = ${bind(column(linkedId))}`);
    const tiers = [];
    if (keys.heavyKey) tiers.push(`COALESCE(CAST(heavy_key = ${bind(column(heavyKey))} AS INTEGER), 0) * 8`);
    if (keys.ip || keys.ipPrefix) tiers.push(`COALESCE(CAST(${networkColumn} = ${bind(column(network))} AS INTEGER), 0) * 4`);
    if (keys.asn) tiers.push(`COALESCE(CAST(asn = ${bind(asn)} AS INTEGER), 0) * 2`);
    if (keys.ja4) tiers.push(`COALESCE(CAST(ja4 = ${bind(ja4Stable(ja4))} AS INTEGER), 0)`);
    const extraCondition = extra ? `${extra} = ${bind(extra === 'heavy_key' ? column(heavyKey) : column(wideKey))} AND ` : '';
    const text = `SELECT visitor_id, id, ts, ${tiers.length ? tiers.join(' + ') : '0'} tier FROM events WHERE ${extraCondition}ts >= ${bind(since)} AND (${conditions.join(' OR ')}) ORDER BY ts DESC, id DESC LIMIT ${scanLimit}`;
    scans.push({ text, args });
  };
  // Without an address the ASN and the JA4 are read apart, each through its own index: read together, a rare ASN went through every event of a common machine model.
  const parts = network == null && linkedId == null && keys.wideKey ? ['asn', 'ja4'].filter(key => keys[key]) : [null];
  for (const only of parts) {
    if (keys.heavyKey) scan('heavy_key', alike || CANDIDATE_SCAN, only);
    if (!alike) scan(keys.wideKey ? 'wide_key' : null, CANDIDATE_SCAN, only);
  }
  return { scans, perVisitor, limit };
};
const rankCandidates = (rows, perVisitor, limit) => {
  const unique = new Map();
  for (const row of rows) if (!unique.has(row[1])) unique.set(row[1], row);
  const all = [...unique.values()].sort((a, b) => b[2] - a[2] || b[1] - a[1]);
  const best = new Map();
  for (const row of all) best.set(row[0], Math.max(best.get(row[0]) ?? -Infinity, row[3]));
  const count = new Map();
  return all.filter(row => { const n = count.get(row[0]) ?? 0; if (n >= perVisitor) return false; count.set(row[0], n + 1); return true; })
    .sort((a, b) => best.get(b[0]) - best.get(a[0]) || b[2] - a[2] || b[1] - a[1]).slice(0, limit);
};

const UPDATE_VISITOR = 'ON CONFLICT (visitor_id) DO UPDATE SET last_seen = excluded.last_seen, hardware = COALESCE(excluded.hardware, visitors.hardware), hardware_changed = COALESCE(excluded.hardware_changed, visitors.hardware_changed) WHERE excluded.last_seen > visitors.last_seen';
const SQL = {
  insert: 'INSERT INTO events (request_id, visitor_id, ts, ip_prefix, ja4, asn, wide_key, heavy_key, ip, linked_id, country, device_key, android_key, data, webhook_due) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)',
  dueWebhooks: 'UPDATE events SET webhook_due = $2 WHERE webhook_due <= $1 AND id IN (SELECT id FROM events WHERE webhook_due <= $1 ORDER BY webhook_due, id LIMIT $3) RETURNING data, webhook_tries',
  setWebhook: 'UPDATE events SET webhook_due = $2, webhook_tries = COALESCE(webhook_tries, 0) + 1 WHERE request_id = $1',
  event: 'SELECT data FROM events WHERE request_id = $1',
  upsertVisitor: 'INSERT INTO visitors (visitor_id, first_seen, last_seen, hardware, hardware_changed) VALUES ($1, $2, $2, $3, $4) ' + UPDATE_VISITOR,
  upsertDevice: 'INSERT INTO devices (device_key, visitor_id, last_seen) VALUES ($1, $2, $3) ON CONFLICT (device_key) DO UPDATE SET visitor_id = excluded.visitor_id, last_seen = excluded.last_seen WHERE excluded.last_seen >= devices.last_seen',
  visitor: 'SELECT first_seen, last_seen, hardware, hardware_changed FROM visitors WHERE visitor_id = $1',
  device: 'SELECT visitor_id FROM devices WHERE device_key = $1',
  visits: 'SELECT data FROM events WHERE visitor_id = $1 ORDER BY ts DESC, id DESC LIMIT $2',
  update: 'UPDATE events SET linked_id = $2, data = $3 WHERE request_id = $1',
  deleteEventsForVisitor: 'DELETE FROM events WHERE visitor_id = $1',
  trimVisitor: `DELETE FROM events WHERE id IN (SELECT id FROM events WHERE visitor_id = $1 LIMIT ${PURGE_BATCH})`,
  deleteDevicesForVisitor: 'DELETE FROM devices WHERE visitor_id = $1',
  deleteVisitor: 'DELETE FROM visitors WHERE visitor_id = $1',
  deleteBefore: `DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < $1 ORDER BY ts LIMIT ${PURGE_BATCH})`,
  deleteOldVisitors: 'DELETE FROM visitors WHERE last_seen < $1',
  deleteOldDevices: 'DELETE FROM devices WHERE last_seen < $1',
};
// Postgres takes lists, one statement answers or saves many visits in order given; rows are written in key order so two statements cannot wait for each other. Do not prepare these statements: measured half as fast.
const PG_COLUMNS = { request_id: 'text', visitor_id: 'text', ts: 'bigint', ip_prefix: 'text', ja4: 'text', asn: 'bigint', wide_key: 'text', heavy_key: 'text', ip: 'text', linked_id: 'text', country: 'text', device_key: 'text', android_key: 'text', data: 'text', webhook_due: 'bigint' };
const PG_SAVE_COLUMNS = { ...PG_COLUMNS, hardware: 'text', hardware_changed: 'bigint', known: 'boolean' };
const pgLists = columns => `unnest(${Object.values(columns).map((type, i) => `$${i + 1}::${type}[]`).join(', ')}) WITH ORDINALITY i(${Object.keys(columns).join(', ')}, n)`;
const turned = (rows, columns) => Object.keys(columns).map((_, i) => rows.map(row => row[i]));
// A known visitor's row is locked first: one deleted since the visit read it is not written again, and deleteVisitor waits for a save under way.
const PG_SAVE = `WITH a AS (SELECT * FROM ${pgLists(PG_SAVE_COLUMNS)}), k AS (SELECT visitor_id FROM visitors WHERE visitor_id IN (SELECT visitor_id FROM a WHERE known) ORDER BY visitor_id FOR NO KEY UPDATE), ` +
  `i AS (SELECT * FROM a WHERE NOT known OR visitor_id IN (SELECT visitor_id FROM k)), e AS (INSERT INTO events (${Object.keys(PG_COLUMNS).join(', ')}) SELECT ${Object.keys(PG_COLUMNS).join(', ')} FROM i ORDER BY n), ` +
  'v AS (INSERT INTO visitors (visitor_id, first_seen, last_seen, hardware, hardware_changed) SELECT visitor_id, MIN(ts), MAX(ts), (ARRAY_AGG(hardware ORDER BY ts DESC, n DESC) FILTER (WHERE hardware IS NOT NULL))[1], MAX(hardware_changed) FROM i GROUP BY visitor_id ORDER BY visitor_id ' + UPDATE_VISITOR + '), ' +
  'd AS (INSERT INTO devices (device_key, visitor_id, last_seen) SELECT DISTINCT ON (k) k, visitor_id, ts FROM (SELECT device_key k, visitor_id, ts, n FROM i UNION ALL SELECT android_key, visitor_id, ts, n FROM i) d WHERE k IS NOT NULL ORDER BY k, ts DESC, n DESC ' +
  'ON CONFLICT (device_key) DO UPDATE SET visitor_id = excluded.visitor_id, last_seen = excluded.last_seen WHERE excluded.last_seen >= devices.last_seen) SELECT n FROM i';
// Some of a visitor's events, in a statement and a commit of its own. 500, not the PURGE_BATCH that suits SQLite: 100,000 events took 2.6 to 4.6 s against 9.6 to 12.8 s at 50 (measured).
// The sub-select hides the id from the planner, which otherwise scanned the table from its start for a visitor owning a tenth of 1,000,000 events (slowest statement 1.2 s against 0.17 s, measured).
// Rows held by another statement are skipped: a second deletion of the same visitor would wait for them, get 0 and fall back to the one big statement of deleteVisitor (measured).
const PG_TRIM = 'DELETE FROM events WHERE id IN (SELECT id FROM events WHERE visitor_id = (SELECT $1::text) LIMIT 500 FOR UPDATE SKIP LOCKED)';

// Velocity for visitor, IP and linkedId; SQLite counts bounded rows in JavaScript, Postgres counts in SQL.
const VELOCITY = { visitor: ['visitor_id', ['ip', 'country', 'linked_id']], ip: ['ip', []], linkedId: ['linked_id', ['ip', 'visitor_id']] };
// Ties do not matter when counting IP events; events_by_ip has no id in its timestamp order, so this avoids sorting them.
SQL.velocity_ip = 'SELECT COUNT(*) "earlier", COUNT(CASE WHEN ts > $5 THEN 1 END) + 1 "events 5m", COUNT(CASE WHEN ts > $6 THEN 1 END) + 1 "events 1h", COUNT(*) + 1 "events 24h" FROM (SELECT ts FROM events WHERE ip = $1 AND ts > $2 AND ts <= $3 ORDER BY ts DESC LIMIT $4) a';
const WINDOWS = [['5m', 'ts > $5'], ['1h', 'ts > $6'], ['24h', null]];
const PG_VELOCITY_COLUMNS = { visitor_id: 'text', ip: 'text', country: 'text', linked_id: 'text', now: 'bigint', day: 'bigint', h1: 'bigint', m5: 'bigint', lim: 'bigint' };
// Calls made while PG_LINES statements run wait and go together in the next one, up to PG_BATCH.
const PG_LINES = 4, PG_BATCH = 64;
const batched = many => {
  const waiting = [];
  let running = 0, planned = false;
  const next = () => {
    planned = false;
    while (waiting.length && running < PG_LINES) {
      const calls = waiting.splice(0, PG_BATCH);
      running++;
      many(calls.map(call => call.value)).then(answers => calls.forEach((call, i) => call.resolve(answers[i])), async error => {
        // Bad data, a constraint or a deadlock of one call must not fail the others; after any other error each call would wait for its own timeout.
        if (calls.length === 1 || !/^(22|23|40)/.test(error.code)) return calls.forEach(call => call.reject(error));
        for (const call of calls) await many([call.value]).then(([answer]) => call.resolve(answer), call.reject);
      }).finally(() => { running--; next(); });
    }
  };
  return value => new Promise((resolve, reject) => {
    waiting.push({ value, resolve, reject });
    if (!planned) { planned = true; setImmediate(next); }
  });
};
for (const [name, [key, columns]] of Object.entries(VELOCITY)) {
  const counts = WINDOWS.flatMap(([window, inside]) => ['events', ...columns].map(column => column === 'events'
    ? `COUNT(${inside ? `CASE WHEN ${inside} THEN 1 END` : '*'}) "events ${window}"`
    : `COUNT(DISTINCT ${inside ? `CASE WHEN ${inside} THEN ${column} END` : column}) "${column} ${window}"`));
  if (name !== 'ip') SQL['velocity_' + name] = `SELECT COUNT(*) - 1 "earlier", ${counts.join(', ')} FROM (` +
    `SELECT * FROM (SELECT ${['ts', ...columns].join(', ')} FROM events WHERE ${key} = $1 AND ts > $2 AND ts <= $3 ORDER BY ts DESC, id DESC LIMIT $4) a` +
    ` UNION ALL SELECT ${['CAST($3 AS BIGINT)', ...columns.map((_, i) => `CAST($${7 + i} AS TEXT)`)].join(', ')}) b`;
}
const PG_VELOCITY = 'SELECT ' + Object.entries(VELOCITY).map(([name, [key, columns]]) => {
  const values = [key, 'day', 'now', 'lim', 'm5', 'h1', ...columns].map(name => 'i.' + name);
  return `CASE WHEN i.${key} IS NOT NULL THEN (SELECT row_to_json(x) FROM (${SQL['velocity_' + name].replace(/\$(\d+)/g, (_, n) => values[n - 1])}) x) END "${name}"`;
}).join(', ') + ` FROM ${pgLists(PG_VELOCITY_COLUMNS)} ORDER BY i.n`;

function countVelocity(rows, columns, now) {
  const counts = Object.fromEntries(['events', ...columns].map(c => [c, {}]));
  const sets = Object.fromEntries(columns.map(c => [c, new Set()]));
  const windows = [['5m', now - 300000], ['1h', now - 3600000], ['24h', now - 86400000]];
  let windowIndex = 0, events = 0;
  for (const row of rows) {
    while (windowIndex < windows.length && row[0] <= windows[windowIndex][1]) {
      counts.events[windows[windowIndex][0]] = events;
      for (const column of columns) counts[column][windows[windowIndex][0]] = sets[column].size;
      windowIndex++;
    }
    events++;
    for (const [i, column] of columns.entries()) if (row[i + 1] != null) sets[column].add(row[i + 1]);
  }
  for (; windowIndex < windows.length; windowIndex++) {
    counts.events[windows[windowIndex][0]] = events;
    for (const column of columns) counts[column][windows[windowIndex][0]] = sets[column].size;
  }
  return { earlier: rows.length - 1, ...Object.fromEntries(Object.entries(counts).flatMap(([key, values]) => Object.entries(values).map(([window, value]) => [key + ' ' + window, value]))) };
}

// Text columns from event data: Postgres refuses NUL in TEXT (a linkedId may hold one), so both stores drop it there; the
// event's JSON keeps it.
const column = value => typeof value === 'string' ? value.replaceAll('\0', '') : null;
// The ja4 column holds the resumption-stable form so candidate lookup survives session resumption.
const eventRow = (e, repeat) => {
  const { wideKey, heavyKey } = repeat ? { wideKey: null, heavyKey: null } : matchKeys(e.signals);
  return [e.requestId, e.visitorId, e.timestamp, repeat ? null : e.ipPrefix ?? null, ja4Stable(e.ja4 ?? null), e.ipInfo?.asn ?? null, wideKey, heavyKey, column(e.ip), column(e.linkedId), column(e.ipInfo?.country), column(e.deviceKey), column(e.androidKey), JSON.stringify(e)];
};
// An unverified visit does not say what the visitor's machine is.
const visitorRow = e => { const hardware = e.verified ? hardwareOf(e.signals) : null; return [hardware && JSON.stringify(hardware), e.hardwareChangedAt ?? null]; };
const toVisitor = row => ({ firstSeen: Number(row.first_seen), lastSeen: Number(row.last_seen), hardware: row.hardware ? JSON.parse(row.hardware) : null, hardwareChangedAt: row.hardware_changed === null ? null : Number(row.hardware_changed) });
const dueRows = rows => rows.map(row => ({ event: JSON.parse(row.data), tries: Number(row.webhook_tries ?? 0) }));
const toEvent = rows => rows.length ? JSON.parse(rows[0].data) : null;
const toEvents = rows => rows.map(row => JSON.parse(row.data));
// [query name, arguments] for the visitor, the IP and the linkedId; null for a missing one.
const velocityQueries = ({ current, now, limit }) => {
  return Object.entries(VELOCITY).map(([name, [key, columns]]) => current[key] == null ? null :
    ['velocity_' + name, [current[key], now - 86400000, now, limit, now - 300000, now - 3600000, ...columns.map(c => current[c])]]);
};
// { visitor, ip, linkedId }: each { earlier, events: { '5m', '1h', '24h' }, <column>: { … } } or null (Postgres counts are strings).
const toVelocity = rows => Object.fromEntries(Object.entries(VELOCITY).map(([name, [, columns]], i) => [name, rows[i] ? {
  earlier: Number(rows[i].earlier),
  ...Object.fromEntries(['events', ...columns].map(c => [c, Object.fromEntries(WINDOWS.map(([w]) => [w, Number(rows[i][c + ' ' + w])]))])),
} : null]));

// Events with start < ts < end of one visitor or linkedId, newest first (oldest first with reverse), after the cursor [ts, id].
function searchQuery({ start = -1, end = Number.MAX_SAFE_INTEGER, visitorId = null, linkedId = null, reverse = false, after = null }, limit) {
  const args = [start, end];
  const where = ['ts > $1', 'ts < $2'];
  if (visitorId !== null) where.push('visitor_id = $' + args.push(visitorId));
  if (linkedId !== null) where.push('linked_id = $' + args.push(column(linkedId)));
  const [op, order] = reverse ? ['>', 'ASC'] : ['<', 'DESC'];
  if (after) where.push(`(ts ${op} $${args.push(after[0])} OR (ts = $${args.length} AND id ${op} $${args.push(after[1])}))`);
  return [`SELECT id, ts, data FROM events WHERE ${where.join(' AND ')} ORDER BY ts ${order}, id ${order} LIMIT $${args.push(limit)}`, args];
}

// At most limit events for which match(event) holds, and the cursor [ts, id] to continue after when more may follow. Time,
// visitor and linkedId go through indexes; match runs on the events, at most maxScan per call, so a rare filter over a long
// window answers with fewer events and a cursor instead of holding the server (SQLite blocks it while it reads).
async function searchEvents(all, { limit, match = null, maxScan = 5000, ...range }) {
  const events = [];
  let { after = null } = range;
  for (let scanned = 0; scanned < maxScan;) {
    const batch = Math.min(match ? Math.max(limit, 200) : limit, maxScan - scanned);
    const rows = await all(...searchQuery({ ...range, after }, batch));
    for (const row of rows) {
      after = [Number(row.ts), Number(row.id)];
      const event = JSON.parse(row.data);
      if ((!match || match(event)) && events.push(event) === limit) return { events, next: after };
    }
    if (rows.length < batch) return { events, next: null };
    scanned += rows.length;
  }
  return { events, next: after };
}

// PUT /events/:id: { linkedId?, tag?, suspect? } (checked by the server) merged into a stored event; null when there is none.
const updated = (event, change) => event && Object.assign(event, change);

export function openStore(file) {
  const db = new DatabaseSync(file, { timeout: 2000 });
  const signalCache = new Map();
  const repeat = repeats();
  // 8 KB pages measured 3013 bytes per event versus 4370 at 4 KB; page_size affects new files only.
  db.exec('PRAGMA page_size = 8192');
  // WAL lets readers coexist with server writes; another writer is waited out up to the timeout.
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA secure_delete = ON');
  // With the default 2 MB cache each commit wrote and read index pages again; a larger -wal means fewer checkpoints.
  db.exec('PRAGMA cache_size = -65536');
  db.exec('PRAGMA wal_autocheckpoint = 4000');
  let group = null;
  const flush = () => {
    if (!group) return;
    const pending = group;
    group = null;
    try { db.exec('COMMIT'); pending.resolve(); }
    catch (error) { if (db.isTransaction) db.exec('ROLLBACK'); signalCache.clear(); repeat.clear(); pending.reject(error); }
  };
  // Runs fn in the open transaction, or a new one: one fsync serves all visits and webhook results waiting in this event-loop
  // turn; callers wait until that commit.
  const grouped = fn => {
    if (!group) {
      db.exec('BEGIN IMMEDIATE');
      group = Promise.withResolvers();
      group.promise.catch(() => {});
      setImmediate(flush);
    }
    try {
      db.exec('SAVEPOINT save');
      fn();
      db.exec('RELEASE save');
    } catch (error) {
      if (db.isTransaction) { db.exec('ROLLBACK TO save'); db.exec('RELEASE save'); }
      else { signalCache.clear(); repeat.clear(); group?.reject(error); group = null; }
      throw error;
    }
    return group.promise;
  };
  const atomic = fn => {
    flush();
    db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); db.exec('COMMIT'); return result; }
    catch (error) { if (db.isTransaction) db.exec('ROLLBACK'); throw error; }
  };
  const write = fn => { flush(); return fn(); };
  const wipe = () => { flush(); db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); };
  const legacy = db.prepare('PRAGMA table_info(visitors)').all().length === 0;
  atomic(() => {
    db.exec(TABLE('INTEGER PRIMARY KEY'));
    db.exec(addColumns(db.prepare('PRAGMA table_info(events)').all().map(column => column.name)) + VISITORS + DEVICES + INDEXES);
    db.exec(addColumns(db.prepare('PRAGMA table_info(visitors)').all().map(column => column.name), '', 'visitors', VISITOR_COLUMNS));
    if (legacy) {
      db.exec('INSERT INTO visitors (visitor_id, first_seen, last_seen) SELECT visitor_id, MIN(ts), MAX(ts) FROM events WHERE true GROUP BY visitor_id ON CONFLICT DO NOTHING');
      db.exec(`INSERT INTO devices (device_key, visitor_id, last_seen) SELECT device_key, visitor_id, ts FROM (SELECT device_key, visitor_id, ts, ROW_NUMBER() OVER (PARTITION BY device_key ORDER BY ts DESC, id DESC) rn FROM (SELECT device_key, visitor_id, ts, id FROM events WHERE device_key IS NOT NULL UNION ALL SELECT android_key, visitor_id, ts, id FROM events WHERE android_key IS NOT NULL)) WHERE rn = 1 AND true ON CONFLICT DO NOTHING`);
    }
  });
  const prepare = sql => db.prepare(sql.replace(/\$(\d+)/g, '?$1'));
  const q = Object.fromEntries(Object.entries(SQL).map(([name, sql]) => [name, prepare(sql)]));
  const candidateQueries = new Map();
  const candidateStatement = query => query.scans.map(scan => { if (!candidateQueries.has(scan.text)) { const statement = prepare(scan.text); statement.setReturnArrays(true); candidateQueries.set(scan.text, statement); } return [candidateQueries.get(scan.text), scan.args]; });
  const candidateData = prepare('SELECT data FROM events WHERE id = $1');
  const read = (id, visitorId) => {
    if (signalCache.get(id)?.visitorId !== visitorId) {
      const event = candidateData.get(id);
      if (!event) return { signals: {}, ip: null };
      cacheSignals(signalCache, id, visitorId, JSON.parse(event.data));
    }
    return signalCache.get(id);
  };
  const velocityLite = Object.fromEntries(Object.entries(VELOCITY).filter(([, [, columns]]) => columns.length).map(([name, [key, columns]]) => {
    const stmt = prepare(`SELECT ${['ts', ...columns].join(', ')} FROM events WHERE ${key} = $1 AND ts > $2 AND ts <= $3 ORDER BY ts DESC, id DESC LIMIT $4`);
    stmt.setReturnArrays(true);
    return [name, stmt];
  }));
  return {
    saveEvent(e, webhookDue = null) {
      try {
        return { committed: grouped(() => {
          q.insert.run(...eventRow(e, repeat.is(e)), webhookDue);
          q.upsertVisitor.run(e.visitorId, e.timestamp, ...visitorRow(e));
          for (const key of new Set([column(e.deviceKey), column(e.androidKey)].filter(value => value !== null))) q.upsertDevice.run(key, e.visitorId, e.timestamp);
        }) };
      } catch (error) { repeat.forget(e.visitorId); throw error; }
    },
    dueWebhooks(now, lease, limit) { return write(() => dueRows(q.dueWebhooks.all(now, lease, limit))); },
    setWebhook(requestId, due) { return grouped(() => q.setWebhook.run(requestId, due)); },
    getEvent(requestId) { return toEvent(q.event.all(requestId)); },
    visitor(visitorId) { const row = q.visitor.get(visitorId); return row ? toVisitor(row) : null; },
    deviceVisitor(key) { return q.device.get(key)?.visitor_id ?? null; },
    candidates(o) {
      const query = candidateQuery(o);
      if (!query) return [];
      const rows = rankCandidates(candidateStatement(query).flatMap(([statement, args]) => statement.all(...args)), query.perVisitor, query.limit);
      return rows.map(([visitorId, id, ts]) => ({
        visitorId,
        // Parse event once, only when matching reads its signals or address.
        get signals() { return read(id, visitorId).signals; },
        get ip() { return read(id, visitorId).ip; },
        ts: Number(ts),
      }));
    },
    visits(visitorId, { limit = 50 } = {}) { return toEvents(q.visits.all(visitorId, limit)); },
    velocity(o) {
      const current = { visitor_id: o.visitorId, ip: column(o.ip), country: column(o.country), linked_id: column(o.linkedId) };
      const queries = velocityQueries({ current, now: o.now, limit: o.limit });
      return toVelocity(queries.map(query => {
        if (!query) return null;
        const [, args] = query, name = query[0].slice(9), [, columns] = VELOCITY[name];
        if (name === 'ip') return q.velocity_ip.get(...args.slice(0, 6));
        const rows = [[o.now, ...columns.map(c => current[c])], ...velocityLite[name].all(...args.slice(0, 4))];
        return countVelocity(rows, columns, o.now);
      }));
    },
    search(o) { return searchEvents((sql, args) => prepare(sql).all(...args), o); },
    updateEvent(requestId, change) {
      const event = updated(toEvent(q.event.all(requestId)), change);
      if (event) write(() => q.update.run(requestId, column(event.linkedId), JSON.stringify(event)));
      return event;
    },
    // Deletes some of a visitor's events; 0 when none are left. Called before deleteVisitor, so that a visitor with many events does not hold up SQLite.
    // The visitor's row goes last, so a deletion cut short can be repeated.
    trimVisitor(visitorId) { flush(); const count = Number(q.trimVisitor.run(visitorId).changes); if (count) signalCache.clear(); return count; },
    deleteVisitor(visitorId) { const count = atomic(() => { q.deleteEventsForVisitor.run(visitorId); q.deleteDevicesForVisitor.run(visitorId); return Number(q.deleteVisitor.run(visitorId).changes); }); signalCache.clear(); repeat.forget(visitorId); wipe(); return count; },
    // Batches keep a large first purge from holding up SQLite or hitting Postgres query_timeout.
    deleteBefore(ts, seenBefore = 0) { flush(); repeat.purge(ts); const count = Number(q.deleteBefore.run(ts).changes); if (count) signalCache.clear(); if (count < PURGE_BATCH) { q.deleteOldVisitors.run(seenBefore); q.deleteOldDevices.run(seenBefore); wipe(); } return count; },
    close() { flush(); db.close(); },
  };
}

export async function openPgStore(url) {
  // Without timeouts a query on a connection whose server vanished never settles, and identify() calls queue behind it.
  const pool = new pg.Pool({ connectionString: url, connectionTimeoutMillis: 5000, query_timeout: 10000 });
  // An idle connection dropped by the server (restart, failover) is replaced on the next query; unhandled, its error
  // would crash the process.
  pool.on('error', error => console.error('postgres: ' + error.message));
  const signalCache = new Map();
  const repeat = repeats();
  const lists = (db, saved) => {
    const q = async (sql, values) => (await db.query(sql, values)).rows;
    return {
      async saveEvent(list) {
        let rows;
        try { rows = await q(PG_SAVE, turned(list.map(([e, webhookDue, known]) => [...eventRow(e, repeat.is(e)), webhookDue, ...visitorRow(e), known]), PG_SAVE_COLUMNS)); }
        catch (error) { for (const [e] of list) repeat.forget(e.visitorId); throw error; }
        for (const [e] of list) saved?.push(e.visitorId);
        const kept = new Set(rows.map(row => Number(row.n)));
        return list.map((_, i) => ({ gone: !kept.has(i + 1) }));
      },
      async visitor(ids) {
        const found = new Map((await q('SELECT visitor_id, first_seen, last_seen, hardware, hardware_changed FROM visitors WHERE visitor_id = ANY($1::text[])', [ids])).map(row => [row.visitor_id, toVisitor(row)]));
        return ids.map(id => found.get(id) ?? null);
      },
      async velocity(list) {
        const rows = await q(PG_VELOCITY, turned(list.map(o => [o.visitorId, column(o.ip), column(o.country), column(o.linkedId), o.now, o.now - 86400000, o.now - 3600000, o.now - 300000, o.limit]), PG_VELOCITY_COLUMNS));
        return rows.map(row => toVelocity(Object.keys(VELOCITY).map(name => row[name])));
      },
      async dueWebhooks(now, lease, limit) { return dueRows(await q(SQL.dueWebhooks, [now, lease, limit])); },
      async setWebhook(requestId, due) { await q(SQL.setWebhook, [requestId, due]); },
      async getEvent(requestId) { return toEvent(await q(SQL.event, [requestId])); },
      async deviceVisitor(key) { return (await q(SQL.device, [key]))[0]?.visitor_id ?? null; },
      async candidates(o) {
        const query = candidateQuery(o);
        if (!query) return [];
        let before = 0;
        const scans = query.scans.map(scan => {
          const text = `(${scan.text.replace(/\$(\d+)/g, (_, n) => '$' + (Number(n) + before))})`;
          before += scan.args.length;
          return text;
        }).join(' UNION ALL ');
        const rows = await q(scans, query.scans.flatMap(scan => scan.args));
        const ranked = rankCandidates(rows.map(row => [row.visitor_id, Number(row.id), Number(row.ts), Number(row.tier)]), query.perVisitor, query.limit);
        const events = new Map();
        const ids = [];
        for (const [visitorId, id] of ranked) {
          const cached = signalCache.get(id);
          if (cached?.visitorId === visitorId) events.set(id, cached);
          else ids.push(id);
        }
        const fetched = ids.length ? await q('SELECT id, visitor_id, data FROM events WHERE id = ANY($1::bigint[])', [ids]) : [];
        for (const row of fetched) {
          const id = Number(row.id), value = JSON.parse(row.data);
          cacheSignals(signalCache, id, row.visitor_id, value);
          events.set(id, signalCache.get(id));
        }
        return ranked.map(([visitorId, id, ts]) => ({ visitorId, ts, signals: events.get(id)?.signals ?? {}, ip: events.get(id)?.ip ?? null }));
      },
      async visits(visitorId, { limit = 50 } = {}) { return toEvents(await q(SQL.visits, [visitorId, limit])); },
      search(o) { return searchEvents(q, o); },
      async updateEvent(requestId, change) {
        const event = updated(toEvent(await q(SQL.event, [requestId])), change);
        if (event) await q(SQL.update, [requestId, column(event.linkedId), JSON.stringify(event)]);
        return event;
      },
      // As in the SQLite store: called until it answers 0, before deleteVisitor.
      async trimVisitor(visitorId) { const count = (await db.query(PG_TRIM, [visitorId])).rowCount; if (count) signalCache.clear(); return count; },
      // The visitor first: once its row is gone no save adds an event, and what earlier ones added is seen by the next statements.
      async deleteVisitor(visitorId) { const count = (await db.query(SQL.deleteVisitor, [visitorId])).rowCount; await q(SQL.deleteEventsForVisitor, [visitorId]); await q(SQL.deleteDevicesForVisitor, [visitorId]); return count; },
      // Batches keep a large first purge from holding up SQLite or hitting Postgres query_timeout.
      async deleteBefore(ts, seenBefore = 0) { repeat.purge(ts); const count = (await db.query(SQL.deleteBefore, [ts])).rowCount; if (count) signalCache.clear(); if (count < PURGE_BATCH) { await q(SQL.deleteOldVisitors, [seenBefore]); await q(SQL.deleteOldDevices, [seenBefore]); } return count; },
    };
  };
  // Processes starting together would race to create the table. The lock is held until this multi-statement query, one
  // implicit transaction, ends. Columns are added only when missing: ALTER TABLE waits for every query on the table.
  const have = (await pool.query("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'events'")).rows.map(row => row.column_name);
  const haveVisitor = (await pool.query("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'visitors'")).rows.map(row => row.column_name);
  const backfill = haveVisitor.length ? '' : `INSERT INTO visitors (visitor_id, first_seen, last_seen) SELECT visitor_id, MIN(ts), MAX(ts) FROM events GROUP BY visitor_id ON CONFLICT DO NOTHING; INSERT INTO devices (device_key, visitor_id, last_seen) SELECT device_key, visitor_id, ts FROM (SELECT device_key, visitor_id, ts, ROW_NUMBER() OVER (PARTITION BY device_key ORDER BY ts DESC, id DESC) rn FROM (SELECT device_key, visitor_id, ts, id FROM events WHERE device_key IS NOT NULL UNION ALL SELECT android_key, visitor_id, ts, id FROM events WHERE android_key IS NOT NULL)) ranked WHERE rn = 1 ON CONFLICT DO NOTHING;`;
  await pool.query({ text: 'SELECT pg_advisory_xact_lock(4206950124);' + TABLE('BIGSERIAL PRIMARY KEY') + addColumns(have, 'IF NOT EXISTS ') + VISITORS + addColumns(haveVisitor, 'IF NOT EXISTS ', 'visitors', VISITOR_COLUMNS) + DEVICES + INDEXES + backfill, query_timeout: 600000 });
  const poolLists = lists(pool);
  const saveBatch = batched(list => poolLists.saveEvent(list));
  const visitorBatch = batched(ids => poolLists.visitor(ids));
  const velocityBatch = batched(list => poolLists.velocity(list));
  const on = (db, wrap = null, saved = null) => {
    const methods = lists(db, saved);
    return {
      ...methods,
      // known: the visitor was read before; if it was deleted since, nothing is saved and the answer is { gone: true }.
      saveEvent: (e, webhookDue = null, known = false) => wrap ? saveBatch([e, webhookDue, known]) : methods.saveEvent([[e, webhookDue, known]]).then(([answer]) => answer),
      visitor: id => wrap ? visitorBatch(id) : methods.visitor([id]).then(([answer]) => answer),
      velocity: o => wrap ? velocityBatch(o) : methods.velocity([o]).then(([answer]) => answer),
    };
  };
  // Runs fn with the store on one connection holding a lock for key until fn ends, so identify() calls for one IP prefix
  // run one at a time across server processes. Their own queries use that connection: waiting for a second one from
  // the pool could deadlock once every connection holds a lock. Released at COMMIT, after the saved event is visible.
  const locked = async (key, fn) => {
    const client = await pool.connect();
    let broken, saved = [];
    // A checked-out connection's errors are ours to handle (unhandled they crash the process); a broken one is discarded.
    const onError = error => { broken = error; };
    client.on('error', onError);
    try {
      // Read committed: each query sees what the lock's previous holder committed, whatever the database's default level. One round trip.
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED; SELECT pg_advisory_xact_lock(4206950, hashtext(' + client.escapeLiteral(String(key)) + '))');
      const result = await fn(on(client, undefined, saved));
      await client.query('COMMIT');
      return result;
    } catch (error) {
      for (const visitorId of saved) repeat.forget(visitorId);
      await client.query('ROLLBACK').catch(e => { broken = e; });
      throw error;
    } finally {
      client.removeListener('error', onError);
      client.release(broken);
    }
  };
  return {
    ...on(pool, true),
    locked,
    // Read, change, write: one update of an event at a time across processes.
    deleteVisitor: async visitorId => { const count = await locked('visitor ' + visitorId, s => s.deleteVisitor(visitorId)); signalCache.clear(); repeat.forget(visitorId); return count; },
    updateEvent: (requestId, change) => locked('event ' + requestId, s => s.updateEvent(requestId, change)),
    close: () => pool.end(),
  };
}
