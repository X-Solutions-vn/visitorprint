import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openStore } from '../src/store.js';
import { matchKeys } from '../src/match.js';
import { DatabaseSync } from 'node:sqlite';

function ev(overrides = {}) {
  return { requestId: 'r1', visitorId: 'A', timestamp: 100, ipPrefix: '203.0.113', ja4: 'jaA', signals: { k: 'value' }, ip: null, userAgent: null, url: null, confidence: null, visitorFound: null, method: null, bot: null, tampering: null, ...overrides };
}

test('round-trip, duplicate IDs, visitors and candidates', () => {
  const store = openStore(':memory:');
  try {
    const events = [ev({requestId:'a1',timestamp:100,signals:{k:'old'}}),ev({requestId:'a2',timestamp:300,signals:{k:'new'}}),ev({requestId:'b',visitorId:'B',timestamp:200,ipPrefix:'other'}),ev({requestId:'c',visitorId:'C',timestamp:250,ja4:'other'}),ev({requestId:'d',visitorId:'D',timestamp:400,ipPrefix:'other',ja4:'other'}),ev({requestId:'e',visitorId:'E',timestamp:50})];
    for (const e of events) store.saveEvent(e);
    assert.deepEqual(store.getEvent('a2'), events[1]); assert.equal(store.getEvent('missing'), null);
    assert.deepEqual(store.visitor('A'), { firstSeen: 100, lastSeen: 300, hardware: null, hardwareChangedAt: null }); assert.equal(store.visitor('a'), null);
    assert.throws(() => store.saveEvent(ev({requestId:'a1',visitorId:'changed'})));
    assert.equal(store.visitor('changed'), null);
    assert.deepEqual(store.getEvent('a1'), events[0]);
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:'jaA',since:100}), [{visitorId:'A',signals:{k:'new'},ip:null,ts:300},{visitorId:'C',signals:{k:'value'},ip:null,ts:250},{visitorId:'B',signals:{k:'value'},ip:null,ts:200}]);
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:'jaA',since:100,limit:2}).map(x=>x.visitorId), ['A','C']);
    store.saveEvent(ev({requestId:'x1',visitorId:'X',timestamp:100,signals:{s:'inFilter'}}));
    store.saveEvent(ev({requestId:'x2',visitorId:'X',timestamp:200,ipPrefix:'10.0.0',signals:{s:'outside'}}));
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:null,since:0}).find(x=>x.visitorId==='X'), {visitorId:'X',signals:{s:'inFilter'},ip:null,ts:100});
    assert.deepEqual(store.candidates({ipPrefix:null,ja4:null,since:0}), []);
  } finally { store.close(); }
});

test('unchanged visits skip indexes; changed signals and purged visits index again', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-repeat-'));
  const file = path.join(dir, 'events.sqlite');
  const store = openStore(file);
  const db = new DatabaseSync(file);
  try {
    const first = ev({ requestId: 'repeat-1', timestamp: 100, ip: '1.1.1.1', signals: { uaFamily: 'u' } });
    await store.saveEvent(first).committed;
    await store.saveEvent({ ...first, requestId: 'repeat-2', timestamp: 200 }).committed;
    const row = id => db.prepare('SELECT ip_prefix, heavy_key, data FROM events WHERE request_id = ?').get(id);
    assert.equal(row('repeat-2').ip_prefix, null);
    assert.equal(row('repeat-2').heavy_key, null);
    assert.deepEqual(JSON.parse(row('repeat-2').data), { ...first, requestId: 'repeat-2', timestamp: 200 });
    await store.saveEvent({ ...first, requestId: 'repeat-3', timestamp: 300, signals: { uaFamily: 'changed' } }).committed;
    assert.notEqual(row('repeat-3').heavy_key, null);
    store.deleteBefore(301);
    await store.saveEvent({ ...first, requestId: 'repeat-4', timestamp: 400, signals: { uaFamily: 'changed' } }).committed;
    assert.notEqual(row('repeat-4').heavy_key, null);
    await store.saveEvent({ ...first, requestId: 'repeat-5', timestamp: 500, signals: { uaFamily: 'changed' } }).committed;
    assert.equal(row('repeat-5').heavy_key, null);
    store.deleteVisitor(first.visitorId);
    await store.saveEvent({ ...first, requestId: 'repeat-6', timestamp: 600, signals: { uaFamily: 'changed' } }).committed;
    assert.notEqual(row('repeat-6').heavy_key, null);
    assert.notEqual(row('repeat-6').ip_prefix, null);
  } finally { db.close(); store.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('candidates: wideKey keeps the events with that browser and canvas, heavyKey ranks its visitors first', () => {
  const store = openStore(':memory:');
  try {
    const signals = (canvas, fonts) => ({ uaFamily: 'u', canvas, fonts });
    store.saveEvent(ev({ requestId: 'h', visitorId: 'H', timestamp: 1, ipPrefix: 'other', signals: signals('c', 'f') }));
    store.saveEvent(ev({ requestId: 'w', visitorId: 'W', timestamp: 2, ipPrefix: 'other', signals: signals('c', 'g') }));
    store.saveEvent(ev({ requestId: 'x', visitorId: 'X', timestamp: 3, ipPrefix: 'other', signals: signals('d', 'f') }));
    const keys = matchKeys(signals('c', 'f'));
    const ids = o => store.candidates({ ipPrefix: null, ja4: 'jaA', since: 0, ...o }).map(c => c.visitorId);
    assert.deepEqual(ids({}), ['X', 'W', 'H']);
    assert.deepEqual(ids({ heavyKey: keys.heavyKey }), ['H', 'X', 'W']);
    assert.deepEqual(ids(keys), ['H', 'W']);
    assert.deepEqual(ids({ ...keys, limit: 1 }), ['H']);
  } finally { store.close(); }
});

test('heavy key finds visitor behind 1500 newer network events by prefix and IP', () => {
  const store = openStore(':memory:');
  try {
    const signals = { uaFamily: 'u', canvas: 'c', fonts: 'f' };
    const heavyKey = matchKeys(signals).heavyKey;
    store.saveEvent(ev({ requestId: 'old-heavy', visitorId: 'returning', timestamp: 1, ip: '203.0.113.1', ipPrefix: '203.0.113', signals }));
    for (let i = 0; i < 1500; i++) store.saveEvent(ev({ requestId: 'new-' + i, visitorId: 'new-' + i, timestamp: i + 2, ip: '203.0.113.2', ipPrefix: '203.0.113', signals: { uaFamily: 'other', canvas: 'x', fonts: 'y' } }));
    for (const key of [{ ipPrefix: '203.0.113' }, { ip: '203.0.113.1' }])
      assert.equal(store.candidates({ ...key, since: 0, heavyKey }).some(candidate => candidate.visitorId === 'returning'), true);
  } finally { store.close(); }
});

test('by ASN or JA4 a visitor is found behind 1500 newer events of its machine model that share only the other one', () => {
  const store = openStore(':memory:');
  try {
    const signals = { uaFamily: 'u', canvas: 'c', fonts: 'f' };
    const keys = matchKeys(signals), add = (visitorId, timestamp, asn, ja4) => store.saveEvent(ev({ requestId: visitorId, visitorId, timestamp, ipPrefix: 'other', ja4, ipInfo: { asn }, signals }));
    add('rare-asn', 1, 7, 'none');
    add('rare-ja4', 2, 9, 'jaR');
    for (let i = 0; i < 1500; i++) add('new-' + i, i + 3, 8, 'jaA');
    const ids = o => store.candidates({ since: 0, perVisitor: 3, limit: 5000, ...keys, ...o }).map(c => c.visitorId);
    assert.equal(ids({ asn: 7, ja4: 'jaA' }).includes('rare-asn'), true);
    assert.equal(ids({ asn: 8, ja4: 'jaR' }).includes('rare-ja4'), true);
    assert.deepEqual(ids({ asn: 7, ja4: 'jaR' }), ['rare-asn', 'rare-ja4'], 'the same ASN ranks before the same JA4');
  } finally { store.close(); }
});

test('trimVisitor deletes the events of a visitor in batches and leaves its row to deleteVisitor', () => {
  const store = openStore(':memory:');
  try {
    for (let i = 0; i < 120; i++) store.saveEvent(ev({ requestId: 'busy-' + i, visitorId: 'busy', timestamp: i }));
    store.saveEvent(ev({ requestId: 'other', visitorId: 'other' }));
    assert.deepEqual([1, 2, 3, 4].map(() => store.trimVisitor('busy')), [50, 50, 20, 0]);
    assert.notEqual(store.visitor('busy'), null);
    assert.equal(store.deleteVisitor('busy'), 1);
    assert.equal(store.visitor('busy'), null);
    assert.equal(store.visits('other').length, 1);
  } finally { store.close(); }
});

test('visits ordering and limits', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({requestId:'t1',visitorId:'T',timestamp:7})); store.saveEvent(ev({requestId:'t2',visitorId:'T',timestamp:7}));
    assert.deepEqual(store.visits('T').map(e=>e.requestId), ['t2','t1']);
    for (let i=0;i<60;i++) store.saveEvent(ev({requestId:'w'+i,visitorId:'W',timestamp:i}));
    assert.equal(store.visits('W').length, 50); assert.deepEqual(store.visits('W',{limit:3}).map(e=>e.timestamp), [59,58,57]); assert.deepEqual(store.visits('unknown'), []);
  } finally { store.close(); }
});

test('same-turn saves share commit; duplicate and close preserve other saves', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  const store = openStore(file);
  const reader = new DatabaseSync(file);
  try {
    const first = store.saveEvent(ev({ requestId: 'group-a' }));
    assert.throws(() => store.saveEvent(ev({ requestId: 'group-a' })));
    const second = store.saveEvent(ev({ requestId: 'group-b' }));
    assert.equal(reader.prepare('SELECT COUNT(*) count FROM events').get().count, 0);
    await Promise.all([first.committed, second.committed]);
    assert.equal(reader.prepare('SELECT COUNT(*) count FROM events').get().count, 2);
    store.saveEvent(ev({ requestId: 'close-save' }));
    store.close();
    assert.equal(reader.prepare('SELECT COUNT(*) count FROM events').get().count, 3);
  } finally { reader.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('webhook results commit together, and resolve once committed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  const store = openStore(file);
  const reader = new DatabaseSync(file);
  const pending = () => reader.prepare('SELECT COUNT(*) count FROM events WHERE webhook_due IS NOT NULL').get().count;
  try {
    await Promise.all(['a', 'b'].map(requestId => store.saveEvent(ev({ requestId }), 100).committed));
    assert.equal(pending(), 2);
    const results = ['a', 'b'].map(requestId => store.setWebhook(requestId, null));
    const saved = store.saveEvent(ev({ requestId: 'c' }), 100);
    assert.equal(pending(), 2, 'one commit for the three, still open');
    await Promise.all([...results, saved.committed]);
    assert.equal(pending(), 1);
    store.setWebhook('c', null);
    assert.deepEqual(store.dueWebhooks(100, 500, 10), [], 'a waiting result counts at once');
  } finally { store.close(); reader.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('file database retains data after reopen', () => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'visitorprint-store-')); const file=path.join(dir,'events.sqlite');
  try { const first=openStore(file); first.saveEvent(ev({requestId:'persist'})); first.close(); const second=openStore(file); try { assert.deepEqual(second.getEvent('persist'),ev({requestId:'persist'})); } finally { second.close(); } }
  finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

test('webhook delivery leases, counts attempts and persists with its event', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  try {
    const first = openStore(file);
    first.saveEvent(ev({ requestId: 'pending' }), 100);
    first.saveEvent(ev({ requestId: 'none' }));
    first.close();
    const store = openStore(file);
    try {
      assert.deepEqual(store.dueWebhooks(99, 500, 10), []);
      assert.deepEqual(store.dueWebhooks(100, 500, 10), [{ event: ev({ requestId: 'pending' }), tries: 0 }]);
      assert.deepEqual(store.dueWebhooks(100, 500, 10), []);
      assert.deepEqual(store.dueWebhooks(500, 900, 10), [{ event: ev({ requestId: 'pending' }), tries: 0 }]);
      store.setWebhook('pending', 1000);
      assert.deepEqual(store.dueWebhooks(1000, 2000, 10), [{ event: ev({ requestId: 'pending' }), tries: 1 }]);
      store.setWebhook('pending', null);
      assert.deepEqual(store.dueWebhooks(2000, 3000, 10), []);
    } finally { store.close(); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('candidates look up exact IP addresses', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({ requestId: 'ip1', visitorId: 'one', ip: '203.0.113.7' }));
    store.saveEvent(ev({ requestId: 'ip2', visitorId: 'two', ip: '203.0.113.9' }));
    assert.deepEqual(store.candidates({ ip: '203.0.113.7', since: 0 }), [{ visitorId: 'one', signals: { k: 'value' }, ip: '203.0.113.7', ts: 100 }]);
    assert.deepEqual(store.candidates({ ip: null, since: 0 }), []);
  } finally { store.close(); }
});

test('file database uses WAL and saves while another connection reads', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  let reader;
  try {
    const store = openStore(file);
    try {
      store.saveEvent(ev({ requestId: 'wal' }));
      reader = new DatabaseSync(file);
      reader.exec('BEGIN');
      reader.prepare('SELECT * FROM events').all();
      store.saveEvent(ev({ requestId: 'during-read' }));
      assert.equal(reader.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
      assert.equal(reader.prepare('PRAGMA page_size').get().page_size, 8192);
    } finally { store.close(); }
  } finally {
    if (reader) { reader.exec('ROLLBACK'); reader.close(); }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('velocity counts the events and distinct values of a visitor, an IP and a linkedId over 5 minutes, an hour and a day', () => {
  const store = openStore(':memory:');
  try {
    const now = 100_000_000;
    // V: 4 earlier events (1 in the last 5 minutes, 3 in the hour); W shares an IP and a linkedId; one event of V is too old.
    for (const [id, visitorId, ago, ip, linkedId, country] of [['a', 'V', 60000, '1.1.1.1', 'L', 'VN'], ['b', 'V', 600000, '2.2.2.2', null, 'VN'], ['c', 'V', 1200000, '1.1.1.1', 'M', 'SE'],
      ['d', 'V', 7200000, '3.3.3.3', 'L', null], ['e', 'W', 120000, '1.1.1.1', 'L', 'VN'], ['f', 'V', 86400000, '4.4.4.4', 'L', 'US']])
      store.saveEvent(ev({ requestId: id, visitorId, timestamp: now - ago, ip, linkedId, ipInfo: country && { country } }));
    const v = store.velocity({ visitorId: 'V', ip: '1.1.1.1', country: 'VN', linkedId: 'L', now, limit: 100 });
    assert.deepEqual(v.visitor, { earlier: 4, events: { '5m': 2, '1h': 4, '24h': 5 }, ip: { '5m': 1, '1h': 2, '24h': 3 }, country: { '5m': 1, '1h': 2, '24h': 2 }, linked_id: { '5m': 1, '1h': 2, '24h': 2 } });
    assert.deepEqual(v.ip, { earlier: 3, events: { '5m': 3, '1h': 4, '24h': 4 } });
    assert.deepEqual(v.linkedId, { earlier: 3, events: { '5m': 3, '1h': 3, '24h': 4 }, ip: { '5m': 1, '1h': 1, '24h': 2 }, visitor_id: { '5m': 2, '1h': 2, '24h': 2 } });
    const capped = store.velocity({ visitorId: 'V', now, limit: 2 });
    assert.deepEqual([capped.visitor.earlier, capped.visitor.events], [2, { '5m': 2, '1h': 3, '24h': 3 }], 'the newest `limit` earlier events');
    assert.deepEqual([capped.ip, capped.linkedId], [null, null], 'no IP or linkedId: nothing to count');
  } finally { store.close(); }
});

test('velocity of an IP counts events sharing a timestamp', () => {
  const store = openStore(':memory:');
  try {
    const now = 100_000_000;
    for (const requestId of ['same-a', 'same-b', 'same-c']) store.saveEvent(ev({ requestId, timestamp: now - 1000, ip: '1.1.1.1' }));
    assert.deepEqual(store.velocity({ ip: '1.1.1.1', now, limit: 10 }).ip.events, { '5m': 4, '1h': 4, '24h': 4 });
  } finally { store.close(); }
});

test('velocity handles null country and linkedId with several values in each window', () => {
  const store = openStore(':memory:');
  try {
    const now = 100_000_000;
    for (const [id, ago, ip] of [['a', 60_000, '1.1.1.1'], ['b', 600_000, '2.2.2.2'], ['c', 7_200_000, '3.3.3.3']])
      store.saveEvent(ev({ requestId: id, visitorId: 'V', timestamp: now - ago, ip, linkedId: null }));
    const result = store.velocity({ visitorId: 'V', country: null, linkedId: null, now, limit: 10 });
    assert.deepEqual(result.visitor.events, { '5m': 2, '1h': 3, '24h': 4 });
    assert.deepEqual(result.visitor.ip, { '5m': 1, '1h': 2, '24h': 3 });
    assert.equal(result.ip, null);
    assert.equal(result.linkedId, null);
  } finally { store.close(); }
});

test('search: time range, visitor, linkedId, filter, order and pagination', async () => {
  const store = openStore(':memory:');
  try {
    for (let i = 0; i < 12; i++) store.saveEvent(ev({ requestId: 's' + i, visitorId: i % 2 ? 'odd' : 'even', timestamp: 1000 + Math.floor(i / 2), linkedId: i % 3 ? null : 'three', suspect: i > 8 }));
    const ids = result => result.events.map(e => e.requestId);
    assert.deepEqual(ids(await store.search({ limit: 3 })), ['s11', 's10', 's9'], 'newest first; one timestamp in insertion order');
    assert.deepEqual(ids(await store.search({ limit: 3, reverse: true })), ['s0', 's1', 's2']);
    assert.deepEqual(ids(await store.search({ limit: 9, start: 1001, end: 1004 })), ['s7', 's6', 's5', 's4'], 'start and end excluded');
    assert.deepEqual(ids(await store.search({ limit: 9, visitorId: 'odd', linkedId: 'three' })), ['s9', 's3']);
    assert.deepEqual(ids(await store.search({ limit: 9, match: e => e.suspect })), ['s11', 's10', 's9']);
    const pages = [];
    for (let after = null, page; !page || page.next; after = page.next) { page = await store.search({ limit: 5, after }); pages.push(ids(page)); }
    assert.deepEqual(pages, [['s11', 's10', 's9', 's8', 's7'], ['s6', 's5', 's4', 's3', 's2'], ['s1', 's0']]);
    const scan = await store.search({ limit: 2, match: e => e.requestId === 's0', maxScan: 5 });
    assert.deepEqual([ids(scan), scan.next !== null], [[], true], 'a rare filter stops after maxScan events with a cursor');
    assert.deepEqual(ids(await store.search({ limit: 2, match: e => e.requestId === 's0', after: scan.next })), ['s0']);
  } finally { store.close(); }
});

test('updateEvent, deleteVisitor and deleteBefore', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({ requestId: 'u1', linkedId: 'old', tag: { a: 1 } }));
    store.saveEvent(ev({ requestId: 'u2', timestamp: 50 }));
    store.saveEvent(ev({ requestId: 'k', visitorId: 'K', timestamp: 300 }));
    assert.deepEqual(store.updateEvent('u1', { linkedId: 'new', suspect: true }), { ...ev({ requestId: 'u1', linkedId: 'new', tag: { a: 1 } }), suspect: true });
    assert.deepEqual(store.getEvent('u1').linkedId, 'new');
    assert.deepEqual(store.velocity({ visitorId: 'X', linkedId: 'new', now: 200, limit: 10 }).linkedId.earlier, 1, 'the linked_id column follows');
    assert.equal(store.updateEvent('missing', { suspect: true }), null);
    assert.equal(store.deleteBefore(100), 1);
    assert.equal(store.deleteVisitor('A'), 1);
    assert.equal(store.deleteVisitor('A'), 0);
    assert.equal(store.visitor('A'), null);
    assert.notEqual(store.visitor('K'), null);
  } finally { store.close(); }
});

test('delete clears cached signals before visitor and highest-id reuse', () => {
  const store = openStore(':memory:');
  try {
    const query = { ipPrefix: '203.0.113', since: 0 };
    store.saveEvent(ev({ requestId: 'before-visitor-delete', signals: { old: true } }));
    assert.deepEqual(store.candidates(query)[0].signals, { old: true });
    store.deleteVisitor('A');
    store.saveEvent(ev({ requestId: 'after-visitor-delete', signals: { fresh: true } }));
    assert.deepEqual(store.candidates(query)[0].signals, { fresh: true });
    store.deleteBefore(101);
    store.saveEvent(ev({ requestId: 'after-highest-id-delete', signals: { newest: true } }));
    assert.deepEqual(store.candidates(query)[0].signals, { newest: true });
  } finally { store.close(); }
});

test('deleteVisitor and final purge remove deleted text from SQLite files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  try {
    const store = openStore(file);
    try {
      store.saveEvent(ev({ requestId: 'erase', visitorId: 'erase-visitor-unique', deviceKey: 'erase-device-unique' }));
      store.getEvent('erase');
      assert.equal(store.deleteVisitor('erase-visitor-unique'), 1);
      assert.equal(store.deleteVisitor('erase-visitor-unique'), 0);
      for (const path of [file, file + '-wal']) {
        const bytes = fs.readFileSync(path);
        assert.equal(bytes.includes(Buffer.from('erase-visitor-unique')), false);
        assert.equal(bytes.includes(Buffer.from('erase-device-unique')), false);
      }
      store.saveEvent(ev({ requestId: 'purge', visitorId: 'purge-visitor-unique', deviceKey: 'purge-device-unique' }));
      store.getEvent('purge');
      assert.equal(store.deleteBefore(101, 101), 1);
      for (const path of [file, file + '-wal']) {
        const bytes = fs.readFileSync(path);
        assert.equal(bytes.includes(Buffer.from('purge-visitor-unique')), false);
        assert.equal(bytes.includes(Buffer.from('purge-device-unique')), false);
      }
    } finally { store.close(); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a table from an older version gains the new columns', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'old.sqlite');
  try {
    const old = new DatabaseSync(file);
    old.exec('CREATE TABLE events (id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL)');
    old.exec('ALTER TABLE events ADD COLUMN device_key TEXT; ALTER TABLE events ADD COLUMN android_key TEXT');
    old.prepare('INSERT INTO events (request_id, visitor_id, ts, device_key, data) VALUES (?, ?, ?, ?, ?)').run('o', 'A', 1, 'legacy', JSON.stringify(ev({ requestId: 'o', timestamp: 1 })));
    old.close();
    for (let i = 0; i < 2; i++) {
      const store = openStore(file);
      try {
        assert.equal(store.getEvent('o').requestId, 'o');
        assert.deepEqual(store.visitor('A'), { firstSeen: 1, lastSeen: i ? 100 : 1, hardware: null, hardwareChangedAt: null });
        assert.equal(store.deviceVisitor('legacy'), 'A');
        assert.equal(store.deviceVisitor('missing'), null);
        assert.equal(store.visitor('new'), null);
        store.saveEvent(ev({ requestId: 'n' + i, ip: '1.1.1.1' }));
        assert.equal(store.velocity({ visitorId: 'A', ip: '1.1.1.1', now: 200, limit: 10 }).ip.earlier, i + 1);
      } finally { store.close(); }
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
