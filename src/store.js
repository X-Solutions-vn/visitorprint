import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { ja4Stable } from './ja4.js';
import { matchKeys } from './match.js';

// One table and one set of queries for SQLite (the default: one file, synchronous calls) and Postgres (several server
// processes can share it; its calls return promises, which identify() and the server await). Written with $n placeholders;
// SQLite gets ?n. Opening a table from an older version adds the columns it lacks.
// ponytail: no backfill. Older events keep those columns empty: they are candidates only on their own /24 (wide_key,
// heavy_key), count in velocity and search only by visitor and time (ip, linked_id, country) and, from apps, are not found
// by their Android ID (android_key), until they age out.
// A pending delivery lives with its event: one INSERT saves both, and deleting a visitor deletes it too. webhook_due is the
// next send time in ms (NULL means none); webhook_tries is attempts so far (NULL means zero).
const TABLE = id => `CREATE TABLE IF NOT EXISTS events (id ${id}, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL);`;
const COLUMNS = ['wide_key TEXT', 'heavy_key TEXT', 'ip TEXT', 'linked_id TEXT', 'country TEXT', 'device_key TEXT', 'android_key TEXT', 'webhook_due BIGINT', 'webhook_tries INTEGER'];
const addColumns = (have, ifNotExists = '') => COLUMNS.filter(column => !have.includes(column.split(' ')[0])).map(column => `ALTER TABLE events ADD COLUMN ${ifNotExists}${column};`).join('');
const INDEXES = ['visitor_id', 'ip_prefix', 'ja4', 'asn', 'wide_key', 'ip', 'linked_id', 'device_key', 'android_key'].map(column => `CREATE INDEX IF NOT EXISTS events_${column}_ts ON events (${column}, ts);`).join('') +
  'CREATE INDEX IF NOT EXISTS events_ts ON events (ts);' +
  'CREATE INDEX IF NOT EXISTS events_webhook_due ON events (webhook_due) WHERE webhook_due IS NOT NULL';

// Latest perVisitor ($5) in-filter events per visitor, at most limit ($6) rows. Join data last so window sorts carry only ids. Visitors with an event sharing every heavy
// signal of the visit ($7, see matchKeys) rank first, then those seen on the same /24, the same ASN, the same JA4, then the
// most recent. withWideKey keeps only events with the visit's browser and canvas ($8), through their index: for the lookup
// by ASN or JA4, which a busy carrier or a browser version shares with far more visitors than the limit.
// ponytail: limit counts rows, so at least limit/3 visitors are compared; more of them sharing every heavy signal (identical
// machines) on one network are cut by recency.
const candidatesSql = (withWideKey, networkColumn = 'ip_prefix') =>
  'SELECT e.visitor_id, e.data FROM (' +
  ' SELECT visitor_id, id, ts, tier, MAX(tier) OVER (PARTITION BY visitor_id) best, ROW_NUMBER() OVER (PARTITION BY visitor_id ORDER BY ts DESC, id DESC) rn FROM (' +
  `  SELECT visitor_id, id, ts, COALESCE(CAST(heavy_key = $7 AS INTEGER), 0) * 8 + COALESCE(CAST(${networkColumn} = $1 AS INTEGER), 0) * 4 + COALESCE(CAST(asn = $2 AS INTEGER), 0) * 2 + COALESCE(CAST(ja4 = $3 AS INTEGER), 0) tier` +
  `  FROM events WHERE ${withWideKey ? 'wide_key = $8 AND ' : ''}ts >= $4 AND (${networkColumn} = $1 OR asn = $2 OR ja4 = $3)) a) b` +
  ' JOIN events e ON e.id = b.id WHERE b.rn <= $5 ORDER BY b.best DESC, b.ts DESC, b.id DESC LIMIT $6';

const SQL = {
  insert: 'INSERT INTO events (request_id, visitor_id, ts, ip_prefix, ja4, asn, wide_key, heavy_key, ip, linked_id, country, device_key, android_key, data, webhook_due) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)',
  dueWebhooks: 'UPDATE events SET webhook_due = $2 WHERE webhook_due <= $1 AND id IN (SELECT id FROM events WHERE webhook_due <= $1 ORDER BY webhook_due, id LIMIT $3) RETURNING data, webhook_tries',
  setWebhook: 'UPDATE events SET webhook_due = $2, webhook_tries = COALESCE(webhook_tries, 0) + 1 WHERE request_id = $1',
  event: 'SELECT data FROM events WHERE request_id = $1',
  visitor: 'SELECT 1 FROM events WHERE visitor_id = $1 LIMIT 1',
  device: 'SELECT visitor_id FROM events WHERE device_key = $1 ORDER BY ts DESC, id DESC LIMIT 1',
  android: 'SELECT visitor_id FROM events WHERE android_key = $1 ORDER BY ts DESC, id DESC LIMIT 1',
  candidates: candidatesSql(false),
  wideCandidates: candidatesSql(true),
  ipCandidates: candidatesSql(false, 'ip'),
  visits: 'SELECT data FROM events WHERE visitor_id = $1 ORDER BY ts DESC, id DESC LIMIT $2',
  update: 'UPDATE events SET linked_id = $2, data = $3 WHERE request_id = $1',
  deleteVisitor: 'DELETE FROM events WHERE visitor_id = $1',
  deleteBefore: 'DELETE FROM events WHERE ts < $1',
};

// Velocity of an event about to be saved at `now`: for its visitor, IP and linkedId (the key column), the events and the
// distinct values of other columns in the last 5 minutes ($5), hour ($6) and day ($2), over the newest `limit` ($4) earlier
// events and this one ($3 and $7…), counted by the database: a busy IP (a carrier's NAT) returns one row, not its events.
const VELOCITY = { visitor: ['visitor_id', ['ip', 'country', 'linked_id']], ip: ['ip', []], linkedId: ['linked_id', ['ip', 'visitor_id']] };
const WINDOWS = [['5m', 'ts > $5'], ['1h', 'ts > $6'], ['24h', null]];
for (const [name, [key, columns]] of Object.entries(VELOCITY)) {
  const counts = WINDOWS.flatMap(([window, inside]) => ['events', ...columns].map(column => column === 'events'
    ? `COUNT(${inside ? `CASE WHEN ${inside} THEN 1 END` : '*'}) "events ${window}"`
    : `COUNT(DISTINCT ${inside ? `CASE WHEN ${inside} THEN ${column} END` : column}) "${column} ${window}"`));
  SQL['velocity_' + name] = `SELECT COUNT(*) - 1 "earlier", ${counts.join(', ')} FROM (` +
    `SELECT * FROM (SELECT ${['ts', ...columns].join(', ')} FROM events WHERE ${key} = $1 AND ts > $2 AND ts <= $3 ORDER BY ts DESC, id DESC LIMIT $4) a` +
    ` UNION ALL SELECT ${['CAST($3 AS BIGINT)', ...columns.map((_, i) => `CAST($${7 + i} AS TEXT)`)].join(', ')}) b`;
}

// Text columns from event data: Postgres refuses NUL in TEXT (a linkedId may hold one), so both stores drop it there; the
// event's JSON keeps it.
const column = value => typeof value === 'string' ? value.replaceAll('\0', '') : null;
// The ja4 column holds the resumption-stable form so candidate lookup survives session resumption.
const eventRow = e => {
  const { wideKey, heavyKey } = matchKeys(e.signals);
  return [e.requestId, e.visitorId, e.timestamp, e.ipPrefix ?? null, ja4Stable(e.ja4 ?? null), e.ipInfo?.asn ?? null, wideKey, heavyKey, column(e.ip), column(e.linkedId), column(e.ipInfo?.country), column(e.deviceKey), column(e.androidKey), JSON.stringify(e)];
};
// [query name, arguments], or null when there is no network to look up by.
const candidateQuery = ({ ip = null, ipPrefix = null, ja4 = null, asn = null, since, limit = 500, perVisitor = 1, heavyKey = null, wideKey = null }) => {
  const network = ip != null ? column(ip) : ipPrefix;
  if (network == null && ja4 == null && asn == null) return null;
  const args = [network, asn, ja4Stable(ja4), since, perVisitor, limit, heavyKey];
  const query = ip != null ? 'ipCandidates' : wideKey == null ? 'candidates' : 'wideCandidates';
  return wideKey == null ? [query, args] : [query, [...args, wideKey]];
};
const dueRows = rows => rows.map(row => ({ event: JSON.parse(row.data), tries: Number(row.webhook_tries ?? 0) }));
const toEvent = rows => rows.length ? JSON.parse(rows[0].data) : null;
const toCandidates = rows => rows.map(row => ({ visitorId: row.visitor_id, signals: JSON.parse(row.data).signals }));
const toEvents = rows => rows.map(row => JSON.parse(row.data));
// [query name, arguments] for the visitor, the IP and the linkedId; null for a missing one.
const velocityQueries = ({ visitorId, ip = null, country = null, linkedId = null, now, limit }) => {
  const current = { visitor_id: visitorId, ip: column(ip), country: column(country), linked_id: column(linkedId) };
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
  // WAL lets readers coexist with server writes; another writer is waited out up to the timeout.
  db.exec('PRAGMA journal_mode = WAL');
  db.exec(TABLE('INTEGER PRIMARY KEY'));
  db.exec(addColumns(db.prepare('PRAGMA table_info(events)').all().map(column => column.name)) + INDEXES);
  const prepare = sql => db.prepare(sql.replace(/\$(\d+)/g, '?$1'));
  const q = Object.fromEntries(Object.entries(SQL).map(([name, sql]) => [name, prepare(sql)]));
  return {
    saveEvent(e, webhookDue = null) { q.insert.run(...eventRow(e), webhookDue); },
    dueWebhooks(now, lease, limit) { return dueRows(q.dueWebhooks.all(now, lease, limit)); },
    setWebhook(requestId, due) { q.setWebhook.run(requestId, due); },
    getEvent(requestId) { return toEvent(q.event.all(requestId)); },
    visitorExists(visitorId) { return q.visitor.all(visitorId).length > 0; },
    deviceVisitor(deviceKey) { return q.device.all(deviceKey)[0]?.visitor_id ?? null; },
    androidVisitor(androidKey) { return q.android.all(androidKey)[0]?.visitor_id ?? null; },
    candidates(o) { const query = candidateQuery(o); return query ? toCandidates(q[query[0]].all(...query[1])) : []; },
    visits(visitorId, { limit = 50 } = {}) { return toEvents(q.visits.all(visitorId, limit)); },
    velocity(o) { return toVelocity(velocityQueries(o).map(query => query && q[query[0]].get(...query[1]))); },
    search(o) { return searchEvents((sql, args) => prepare(sql).all(...args), o); },
    updateEvent(requestId, change) {
      const event = updated(toEvent(q.event.all(requestId)), change);
      if (event) q.update.run(requestId, column(event.linkedId), JSON.stringify(event));
      return event;
    },
    deleteVisitor(visitorId) { return Number(q.deleteVisitor.run(visitorId).changes); },
    deleteBefore(ts) { return Number(q.deleteBefore.run(ts).changes); },
    close() { db.close(); },
  };
}

export async function openPgStore(url) {
  // Without timeouts a query on a connection whose server vanished never settles, and identify() calls queue behind it.
  const pool = new pg.Pool({ connectionString: url, connectionTimeoutMillis: 5000, query_timeout: 10000 });
  // An idle connection dropped by the server (restart, failover) is replaced on the next query; unhandled, its error
  // would crash the process.
  pool.on('error', error => console.error('postgres: ' + error.message));
  const on = db => {
    const q = async (sql, values) => (await db.query(sql, values)).rows;
    return {
      async saveEvent(e, webhookDue = null) { await q(SQL.insert, [...eventRow(e), webhookDue]); },
      async dueWebhooks(now, lease, limit) { return dueRows(await q(SQL.dueWebhooks, [now, lease, limit])); },
      async setWebhook(requestId, due) { await q(SQL.setWebhook, [requestId, due]); },
      async getEvent(requestId) { return toEvent(await q(SQL.event, [requestId])); },
      async visitorExists(visitorId) { return (await q(SQL.visitor, [visitorId])).length > 0; },
      async deviceVisitor(deviceKey) { return (await q(SQL.device, [deviceKey]))[0]?.visitor_id ?? null; },
      async androidVisitor(androidKey) { return (await q(SQL.android, [androidKey]))[0]?.visitor_id ?? null; },
      async candidates(o) { const query = candidateQuery(o); return query ? toCandidates(await q(SQL[query[0]], query[1])) : []; },
      async visits(visitorId, { limit = 50 } = {}) { return toEvents(await q(SQL.visits, [visitorId, limit])); },
      async velocity(o) { return toVelocity(await Promise.all(velocityQueries(o).map(async query => query && (await q(SQL[query[0]], query[1]))[0]))); },
      search(o) { return searchEvents(q, o); },
      async updateEvent(requestId, change) {
        const event = updated(toEvent(await q(SQL.event, [requestId])), change);
        if (event) await q(SQL.update, [requestId, column(event.linkedId), JSON.stringify(event)]);
        return event;
      },
      async deleteVisitor(visitorId) { return (await db.query(SQL.deleteVisitor, [visitorId])).rowCount; },
      async deleteBefore(ts) { return (await db.query(SQL.deleteBefore, [ts])).rowCount; },
    };
  };
  // Processes starting together would race to create the table. The lock is held until this multi-statement query, one
  // implicit transaction, ends. Columns are added only when missing: ALTER TABLE waits for every query on the table.
  const have = (await pool.query("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'events'")).rows.map(row => row.column_name);
  await pool.query('SELECT pg_advisory_xact_lock(4206950124);' + TABLE('BIGSERIAL PRIMARY KEY') + addColumns(have, 'IF NOT EXISTS ') + INDEXES);
  // Runs fn with the store on one connection holding a lock for key until fn ends, so identify() calls for one IP prefix
  // run one at a time across server processes. Their own queries use that connection: waiting for a second one from
  // the pool could deadlock once every connection holds a lock. Released at COMMIT, after the saved event is visible.
  const locked = async (key, fn) => {
    const client = await pool.connect();
    let broken;
    // A checked-out connection's errors are ours to handle (unhandled they crash the process); a broken one is discarded.
    const onError = error => { broken = error; };
    client.on('error', onError);
    try {
      // Read committed: each query sees what the lock's previous holder committed, whatever the database's default level.
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await client.query('SELECT pg_advisory_xact_lock(4206950, hashtext($1))', [String(key)]);
      const result = await fn(on(client));
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(e => { broken = e; });
      throw error;
    } finally {
      client.removeListener('error', onError);
      client.release(broken);
    }
  };
  return {
    ...on(pool),
    locked,
    // Read, change, write: one update of an event at a time across processes.
    updateEvent: (requestId, change) => locked('event ' + requestId, s => s.updateEvent(requestId, change)),
    close: () => pool.end(),
  };
}
