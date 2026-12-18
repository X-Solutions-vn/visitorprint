import { DatabaseSync } from 'node:sqlite';
import { ja4Stable } from './ja4.js';

export function openStore(file) {
  const db = new DatabaseSync(file);
  db.exec(
    'CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts INTEGER NOT NULL, ip_prefix TEXT, ja4 TEXT, asn INTEGER, data TEXT NOT NULL);' +
    'CREATE INDEX IF NOT EXISTS events_visitor_ts ON events (visitor_id, ts);' +
    'CREATE INDEX IF NOT EXISTS events_ip_prefix_ts ON events (ip_prefix, ts);' +
    'CREATE INDEX IF NOT EXISTS events_ja4_ts ON events (ja4, ts);' +
    'CREATE INDEX IF NOT EXISTS events_asn_ts ON events (asn, ts)'
  );

  const insert = db.prepare('INSERT INTO events (request_id, visitor_id, ts, ip_prefix, ja4, asn, data) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const byRequestId = db.prepare('SELECT data FROM events WHERE request_id = ?');
  const byVisitorId = db.prepare('SELECT 1 FROM events WHERE visitor_id = ? LIMIT 1');
  // Latest $perVisitor in-filter events per visitor. Visitors seen on the same /24 rank first, then same ASN, then same JA4, so the broad
  // ASN/JA4 matches never push a same-network visitor out of the limit.
  // ponytail: limit counts rows, so with perVisitor 3 at least limit/3 visitors are compared; rank visitors first if busy
  // networks need more.
  const matchingCandidates = db.prepare(
    'SELECT visitor_id, data FROM (' +
    ' SELECT visitor_id, data, ts, id, MAX(tier) OVER (PARTITION BY visitor_id) best, ROW_NUMBER() OVER (PARTITION BY visitor_id ORDER BY ts DESC, id DESC) rn FROM (' +
    '  SELECT visitor_id, data, ts, id, IFNULL(ip_prefix = $prefix, 0) * 4 + IFNULL(asn = $asn, 0) * 2 + IFNULL(ja4 = $ja4, 0) tier' +
    '  FROM events WHERE ts >= $since AND (ip_prefix = $prefix OR asn = $asn OR ja4 = $ja4)))' +
    ' WHERE rn <= $perVisitor ORDER BY best DESC, ts DESC, id DESC LIMIT $limit'
  );
  const visitorEvents = db.prepare('SELECT data FROM events WHERE visitor_id = ? ORDER BY ts DESC, id DESC LIMIT ?');

  return {
    saveEvent(e) {
      // ja4 column holds the resumption-stable form so candidate lookup survives session resumption.
      insert.run(e.requestId, e.visitorId, e.timestamp, e.ipPrefix ?? null, ja4Stable(e.ja4 ?? null), e.ipInfo?.asn ?? null, JSON.stringify(e));
    },
    getEvent(requestId) {
      const row = byRequestId.get(requestId);
      return row ? JSON.parse(row.data) : null;
    },
    visitorExists(visitorId) {
      return Boolean(byVisitorId.get(visitorId));
    },
    candidates({ ipPrefix, ja4, asn = null, since, limit = 500, perVisitor = 1 }) {
      if (ipPrefix == null && ja4 == null && asn == null) return [];
      return matchingCandidates.all({ prefix: ipPrefix ?? null, asn, ja4: ja4Stable(ja4 ?? null), since, limit, perVisitor }).map(row => ({
        visitorId: row.visitor_id,
        signals: JSON.parse(row.data).signals
      }));
    },
    visits(visitorId, { limit = 50 } = {}) {
      return visitorEvents.all(visitorId, limit).map(row => JSON.parse(row.data));
    },
    close() {
      db.close();
    }
  };
}
