import { DatabaseSync } from 'node:sqlite';
import { ja4Stable } from './ja4.js';

export function openStore(file) {
  const db = new DatabaseSync(file);
  db.exec(
    'CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts INTEGER NOT NULL, ip_prefix TEXT, ja4 TEXT, data TEXT NOT NULL);' +
    'CREATE INDEX IF NOT EXISTS events_visitor_ts ON events (visitor_id, ts);' +
    'CREATE INDEX IF NOT EXISTS events_ip_prefix_ts ON events (ip_prefix, ts);' +
    'CREATE INDEX IF NOT EXISTS events_ja4_ts ON events (ja4, ts)'
  );

  const insert = db.prepare('INSERT INTO events (request_id, visitor_id, ts, ip_prefix, ja4, data) VALUES (?, ?, ?, ?, ?, ?)');
  const byRequestId = db.prepare('SELECT data FROM events WHERE request_id = ?');
  const byVisitorId = db.prepare('SELECT 1 FROM events WHERE visitor_id = ? LIMIT 1');
  const matchingCandidates = db.prepare('SELECT visitor_id, data, ts, id FROM (SELECT visitor_id, data, ts, id, ROW_NUMBER() OVER (PARTITION BY visitor_id ORDER BY ts DESC, id DESC) rn FROM events WHERE ts >= ? AND (ip_prefix = ? OR ja4 = ?)) WHERE rn = 1 ORDER BY ts DESC, id DESC LIMIT ?');
  const visitorEvents = db.prepare('SELECT data FROM events WHERE visitor_id = ? ORDER BY ts DESC, id DESC LIMIT ?');

  return {
    saveEvent(e) {
      // ja4 column holds the resumption-stable form so candidate lookup survives session resumption.
      insert.run(e.requestId, e.visitorId, e.timestamp, e.ipPrefix ?? null, ja4Stable(e.ja4 ?? null), JSON.stringify(e));
    },
    getEvent(requestId) {
      const row = byRequestId.get(requestId);
      return row ? JSON.parse(row.data) : null;
    },
    visitorExists(visitorId) {
      return Boolean(byVisitorId.get(visitorId));
    },
    candidates({ ipPrefix, ja4, since, limit = 500 }) {
      if (ipPrefix == null && ja4 == null) return [];
      return matchingCandidates.all(since, ipPrefix ?? null, ja4Stable(ja4 ?? null), limit).map(row => ({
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
