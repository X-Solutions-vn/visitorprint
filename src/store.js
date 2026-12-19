import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { ja4Stable } from './ja4.js';

// One table and one set of queries for SQLite (the default: one file, synchronous calls) and Postgres (several server
// processes can share it; its calls return promises, which identify() and the server await). Written with $n placeholders;
// SQLite gets ?n.
const schema = id =>
  `CREATE TABLE IF NOT EXISTS events (id ${id}, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL);` +
  'CREATE INDEX IF NOT EXISTS events_visitor_ts ON events (visitor_id, ts);' +
  'CREATE INDEX IF NOT EXISTS events_ip_prefix_ts ON events (ip_prefix, ts);' +
  'CREATE INDEX IF NOT EXISTS events_ja4_ts ON events (ja4, ts);' +
  'CREATE INDEX IF NOT EXISTS events_asn_ts ON events (asn, ts)';

const SQL = {
  insert: 'INSERT INTO events (request_id, visitor_id, ts, ip_prefix, ja4, asn, data) VALUES ($1, $2, $3, $4, $5, $6, $7)',
  event: 'SELECT data FROM events WHERE request_id = $1',
  visitor: 'SELECT 1 FROM events WHERE visitor_id = $1 LIMIT 1',
  // Latest perVisitor ($5) in-filter events per visitor. Visitors seen on the same /24 rank first, then same ASN, then same JA4,
  // so the broad ASN/JA4 matches never push a same-network visitor out of the limit ($6).
  // ponytail: limit counts rows, so with perVisitor 3 at least limit/3 visitors are compared; rank visitors first if busy
  // networks need more.
  candidates:
    'SELECT visitor_id, data FROM (' +
    ' SELECT visitor_id, data, ts, id, MAX(tier) OVER (PARTITION BY visitor_id) best, ROW_NUMBER() OVER (PARTITION BY visitor_id ORDER BY ts DESC, id DESC) rn FROM (' +
    '  SELECT visitor_id, data, ts, id, COALESCE(CAST(ip_prefix = $1 AS INTEGER), 0) * 4 + COALESCE(CAST(asn = $2 AS INTEGER), 0) * 2 + COALESCE(CAST(ja4 = $3 AS INTEGER), 0) tier' +
    '  FROM events WHERE ts >= $4 AND (ip_prefix = $1 OR asn = $2 OR ja4 = $3)) a) b' +
    ' WHERE rn <= $5 ORDER BY best DESC, ts DESC, id DESC LIMIT $6',
  visits: 'SELECT data FROM events WHERE visitor_id = $1 ORDER BY ts DESC, id DESC LIMIT $2',
};

// The ja4 column holds the resumption-stable form so candidate lookup survives session resumption.
const eventRow = e => [e.requestId, e.visitorId, e.timestamp, e.ipPrefix ?? null, ja4Stable(e.ja4 ?? null), e.ipInfo?.asn ?? null, JSON.stringify(e)];
const candidateArgs = ({ ipPrefix = null, ja4 = null, asn = null, since, limit = 500, perVisitor = 1 }) =>
  ipPrefix == null && ja4 == null && asn == null ? null : [ipPrefix, asn, ja4Stable(ja4), since, perVisitor, limit];
const toEvent = rows => rows.length ? JSON.parse(rows[0].data) : null;
const toCandidates = rows => rows.map(row => ({ visitorId: row.visitor_id, signals: JSON.parse(row.data).signals }));
const toEvents = rows => rows.map(row => JSON.parse(row.data));

export function openStore(file) {
  const db = new DatabaseSync(file);
  db.exec(schema('INTEGER PRIMARY KEY'));
  const q = Object.fromEntries(Object.entries(SQL).map(([name, sql]) => [name, db.prepare(sql.replace(/\$(\d+)/g, '?$1'))]));
  return {
    saveEvent(e) { q.insert.run(...eventRow(e)); },
    getEvent(requestId) { return toEvent(q.event.all(requestId)); },
    visitorExists(visitorId) { return q.visitor.all(visitorId).length > 0; },
    candidates(o) { const args = candidateArgs(o); return args ? toCandidates(q.candidates.all(...args)) : []; },
    visits(visitorId, { limit = 50 } = {}) { return toEvents(q.visits.all(visitorId, limit)); },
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
      async saveEvent(e) { await q(SQL.insert, eventRow(e)); },
      async getEvent(requestId) { return toEvent(await q(SQL.event, [requestId])); },
      async visitorExists(visitorId) { return (await q(SQL.visitor, [visitorId])).length > 0; },
      async candidates(o) { const args = candidateArgs(o); return args ? toCandidates(await q(SQL.candidates, args)) : []; },
      async visits(visitorId, { limit = 50 } = {}) { return toEvents(await q(SQL.visits, [visitorId, limit])); },
    };
  };
  // Processes starting together would race to create the table. The lock is held until this multi-statement query, one
  // implicit transaction, ends.
  await pool.query('SELECT pg_advisory_xact_lock(4206950124);' + schema('BIGSERIAL PRIMARY KEY'));
  return {
    ...on(pool),
    // Runs fn with the store on one connection holding a lock for key until fn ends, so identify() calls for one IP prefix
    // run one at a time across server processes. Their own queries use that connection: waiting for a second one from
    // the pool could deadlock once every connection holds a lock. Released at COMMIT, after the saved event is visible.
    async locked(key, fn) {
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
    },
    close: () => pool.end(),
  };
}
